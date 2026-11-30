//! Headless wgpu runner for the 3-pass Chromatic-metal pipeline.

use std::sync::mpsc;

use anyhow::{Context, Result, anyhow};

use crate::params::MetalParams;

const SHADER: &str = include_str!("chromatic_metal.wgsl");
const BLUR_UNIFORM_SIZE: u64 = 32;
const MAIN_UNIFORM_SIZE: u64 = 128;

/// Device + pipelines, reused for every object and frame.
#[derive(Debug)]
pub(crate) struct Renderer {
    device: wgpu::Device,
    queue: wgpu::Queue,
    layout: wgpu::BindGroupLayout,
    blur_pipeline: wgpu::RenderPipeline,
    main_pipeline: wgpu::RenderPipeline,
    pub(crate) adapter_info: wgpu::AdapterInfo,
}

/// Blur results for one object; frames are rendered from it.
#[derive(Debug)]
pub(crate) struct Prepared {
    width: u32,
    height: u32,
    main_bind: wgpu::BindGroup,
    params_buf: wgpu::Buffer,
    output: wgpu::Texture,
    readback: wgpu::Buffer,
    padded_row: u32,
}

impl Renderer {
    /// Picks a hardware adapter (DX12/Vulkan/Metal) unless `force_software`,
    /// falling back to the platform software adapter (WARP on Windows).
    pub(crate) fn new(force_software: bool) -> Result<Self> {
        let mut desc = wgpu::InstanceDescriptor::new_without_display_handle();
        desc.backends = wgpu::Backends::from_env().unwrap_or(wgpu::Backends::PRIMARY);
        let instance = wgpu::Instance::new(desc);

        let request = |fallback: bool| {
            pollster::block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                force_fallback_adapter: fallback,
                compatible_surface: None,
            }))
        };
        let adapter = if force_software {
            request(true).context("no software (fallback) adapter available")?
        } else {
            match request(false) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("no hardware adapter ({e}); falling back to software adapter");
                    request(true).context("no GPU or software adapter available")?
                }
            }
        };
        let adapter_info = adapter.get_info();

        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("burrow-assetgen"),
            // Supersampled canvases exceed the 2048 px downlevel default.
            required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter.limits()),
            ..Default::default()
        }))
        .context("request_device")?;

        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("chromatic_metal.wgsl"),
            source: wgpu::ShaderSource::Wgsl(SHADER.into()),
        });

        let uniform_entry = |binding, size| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::FRAGMENT,
            ty: wgpu::BindingType::Buffer {
                ty: wgpu::BufferBindingType::Uniform,
                has_dynamic_offset: false,
                min_binding_size: wgpu::BufferSize::new(size),
            },
            count: None,
        };
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("metal layout"),
            entries: &[
                wgpu::BindGroupLayoutEntry {
                    binding: 0,
                    visibility: wgpu::ShaderStages::FRAGMENT,
                    ty: wgpu::BindingType::Texture {
                        sample_type: wgpu::TextureSampleType::Float { filterable: false },
                        view_dimension: wgpu::TextureViewDimension::D2,
                        multisampled: false,
                    },
                    count: None,
                },
                uniform_entry(1, BLUR_UNIFORM_SIZE),
                uniform_entry(2, MAIN_UNIFORM_SIZE),
            ],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("metal pipeline layout"),
            bind_group_layouts: &[Some(&layout)],
            immediate_size: 0,
        });
        let make_pipeline = |entry: &str, format: wgpu::TextureFormat| {
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(entry),
                layout: Some(&pipeline_layout),
                vertex: wgpu::VertexState {
                    module: &module,
                    entry_point: Some("vs_main"),
                    compilation_options: Default::default(),
                    buffers: &[],
                },
                primitive: wgpu::PrimitiveState::default(),
                depth_stencil: None,
                multisample: wgpu::MultisampleState::default(),
                fragment: Some(wgpu::FragmentState {
                    module: &module,
                    entry_point: Some(entry),
                    compilation_options: Default::default(),
                    targets: &[Some(wgpu::ColorTargetState {
                        format,
                        blend: None,
                        write_mask: wgpu::ColorWrites::ALL,
                    })],
                }),
                multiview_mask: None,
                cache: None,
            })
        };
        let blur_pipeline = make_pipeline("fs_blur", wgpu::TextureFormat::Rgba16Float);
        let main_pipeline = make_pipeline("fs_main", wgpu::TextureFormat::Rgba8Unorm);

        Ok(Self {
            device,
            queue,
            layout,
            blur_pipeline,
            main_pipeline,
            adapter_info,
        })
    }

    fn texture(&self, label: &str, w: u32, h: u32, format: wgpu::TextureFormat) -> wgpu::Texture {
        self.device.create_texture(&wgpu::TextureDescriptor {
            label: Some(label),
            size: wgpu::Extent3d {
                width: w,
                height: h,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::TEXTURE_BINDING
                | wgpu::TextureUsages::RENDER_ATTACHMENT
                | wgpu::TextureUsages::COPY_DST
                | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        })
    }

    fn uniform(&self, label: &str, bytes: &[u8]) -> wgpu::Buffer {
        let buf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some(label),
            size: bytes.len() as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        self.queue.write_buffer(&buf, 0, bytes);
        buf
    }

    fn bind(
        &self,
        tex: &wgpu::Texture,
        blur: &wgpu::Buffer,
        params: &wgpu::Buffer,
    ) -> wgpu::BindGroup {
        let view = tex.create_view(&Default::default());
        self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: None,
            layout: &self.layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: wgpu::BindingResource::TextureView(&view),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: blur.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: params.as_entire_binding(),
                },
            ],
        })
    }

    fn pass(
        &self,
        encoder: &mut wgpu::CommandEncoder,
        pipeline: &wgpu::RenderPipeline,
        bind: &wgpu::BindGroup,
        target: &wgpu::Texture,
    ) {
        let view = target.create_view(&Default::default());
        let mut rp = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
            label: None,
            color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                view: &view,
                depth_slice: None,
                resolve_target: None,
                ops: wgpu::Operations {
                    load: wgpu::LoadOp::Clear(wgpu::Color::TRANSPARENT),
                    store: wgpu::StoreOp::Store,
                },
            })],
            ..Default::default()
        });
        rp.set_pipeline(pipeline);
        rp.set_bind_group(0, bind, &[]);
        rp.draw(0..3, 0..1);
    }

    /// Uploads the alpha mask and runs the H and V blur passes (time
    /// independent), returning the state needed to render frames.
    pub(crate) fn prepare(
        &self,
        width: u32,
        height: u32,
        mask: &[u8],
        sigma: f32,
        radius: i32,
    ) -> Result<Prepared> {
        if mask.len() != (width * height) as usize {
            return Err(anyhow!("mask size mismatch"));
        }
        let input = self.texture("mask", width, height, wgpu::TextureFormat::R8Unorm);
        self.queue.write_texture(
            wgpu::TexelCopyTextureInfo {
                texture: &input,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            mask,
            wgpu::TexelCopyBufferLayout {
                offset: 0,
                bytes_per_row: Some(width),
                rows_per_image: Some(height),
            },
            wgpu::Extent3d {
                width,
                height,
                depth_or_array_layers: 1,
            },
        );
        // The reference uses rgba8unorm intermediates; 8-bit edge masks
        // posterise the height field near the rim, so keep them in half float.
        let mask_fmt = wgpu::TextureFormat::Rgba16Float;
        let inter1 = self.texture("intermediate1", width, height, mask_fmt);
        let inter2 = self.texture("intermediate2", width, height, mask_fmt);
        let output = self.texture("output", width, height, wgpu::TextureFormat::Rgba8Unorm);

        let blur_h = self.uniform("blur h", &blur_bytes([1, 0], radius, sigma));
        let blur_v = self.uniform("blur v", &blur_bytes([0, 1], radius, sigma));
        let params_buf = self.uniform("params", &MetalParams::default().to_bytes());

        let mut enc = self.device.create_command_encoder(&Default::default());
        self.pass(
            &mut enc,
            &self.blur_pipeline,
            &self.bind(&input, &blur_h, &params_buf),
            &inter1,
        );
        self.pass(
            &mut enc,
            &self.blur_pipeline,
            &self.bind(&inter1, &blur_v, &params_buf),
            &inter2,
        );
        self.queue.submit([enc.finish()]);

        let main_bind = self.bind(&inter2, &blur_v, &params_buf);
        let padded_row = (width * 4).div_ceil(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT)
            * wgpu::COPY_BYTES_PER_ROW_ALIGNMENT;
        let readback = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("readback"),
            size: u64::from(padded_row) * u64::from(height),
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        Ok(Prepared {
            width,
            height,
            main_bind,
            params_buf,
            output,
            readback,
            padded_row,
        })
    }

    /// Runs the main pass with `params`; returns tightly packed
    /// premultiplied RGBA8.
    pub(crate) fn render_frame(&self, prep: &Prepared, params: &MetalParams) -> Result<Vec<u8>> {
        self.queue
            .write_buffer(&prep.params_buf, 0, &params.to_bytes());
        let mut enc = self.device.create_command_encoder(&Default::default());
        self.pass(&mut enc, &self.main_pipeline, &prep.main_bind, &prep.output);
        enc.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &prep.output,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &prep.readback,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(prep.padded_row),
                    rows_per_image: Some(prep.height),
                },
            },
            wgpu::Extent3d {
                width: prep.width,
                height: prep.height,
                depth_or_array_layers: 1,
            },
        );
        self.queue.submit([enc.finish()]);

        let slice = prep.readback.slice(..);
        let (tx, rx) = mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        self.device
            .poll(wgpu::PollType::wait_indefinitely())
            .map_err(|e| anyhow!("device poll: {e}"))?;
        rx.recv()
            .context("map callback dropped")?
            .map_err(|e| anyhow!("buffer map: {e}"))?;

        let row = (prep.width * 4) as usize;
        let mut out = Vec::with_capacity(row * prep.height as usize);
        {
            let data = slice.get_mapped_range();
            for y in 0..prep.height as usize {
                let start = y * prep.padded_row as usize;
                out.extend_from_slice(&data[start..start + row]);
            }
        }
        prep.readback.unmap();
        Ok(out)
    }
}

fn blur_bytes(dir: [i32; 2], radius: i32, sigma: f32) -> Vec<u8> {
    let mut b = Vec::with_capacity(BLUR_UNIFORM_SIZE as usize);
    for v in [dir[0], dir[1], radius, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for v in [sigma, 0.0, 0.0, 0.0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b
}
