interface Window {
  __TAURI__: {
    invoke: <T>(command: string, args?: Record<string, unknown>) => Promise<T>;
    event: {
      listen: <T>(event: string, handler: (event: { payload: T }) => void) => Promise<() => void>;
      emit: (event: string, payload: unknown) => Promise<void>;
    };
  };
}
