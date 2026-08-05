import { useEffect, useRef } from 'react';

declare const window: any;

export function useTauriEvent<T>(event: string, handler: (payload: T) => void) {
  const handlerRef = useRef(handler);
  handlerRef.current = handler;

  useEffect(() => {
    let unlisten: (() => void) | null = null;

    window.__TAURI__.event.listen<T>(event, (e: { payload: T }) => {
      handlerRef.current(e.payload);
    }).then((fn: () => void) => {
      unlisten = fn;
    });

    return () => {
      unlisten?.();
    };
  }, [event]);
}
