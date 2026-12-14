import { PointerEvent as ReactPointerEvent, useCallback, useEffect, useRef, useState } from 'react';

export interface ScrollPositionState {
  hasOverflow: boolean;
  canScrollUp: boolean;
  canScrollDown: boolean;
}

export function useVerticalDragScroll(itemCount: number) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [scrollState, setScrollState] = useState<ScrollPositionState>({
    hasOverflow: false,
    canScrollUp: false,
    canScrollDown: false,
  });

  const dragStateRef = useRef<{
    active: boolean;
    engaged: boolean;
    pointerId: number;
    startX: number;
    startY: number;
    startScrollTop: number;
  }>({
    active: false,
    engaged: false,
    pointerId: -1,
    startX: 0,
    startY: 0,
    startScrollTop: 0,
  });

  const updateScrollState = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const maxScroll = Math.max(0, el.scrollHeight - el.clientHeight);
    const hasOverflow = maxScroll > 4;
    const canScrollUp = el.scrollTop > 4;
    const canScrollDown = el.scrollTop < maxScroll - 4;
    setScrollState((prev) =>
      prev.hasOverflow === hasOverflow &&
      prev.canScrollUp === canScrollUp &&
      prev.canScrollDown === canScrollDown
        ? prev
        : { hasOverflow, canScrollUp, canScrollDown }
    );
  }, []);

  useEffect(() => {
    updateScrollState();
    const el = scrollRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => updateScrollState());
    observer.observe(el);
    return () => observer.disconnect();
  }, [itemCount, updateScrollState]);

  const handlePointerDown = useCallback((e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== 'mouse' || e.button !== 0) return;
    const el = scrollRef.current;
    if (!el) return;

    const target = e.target as HTMLElement | null;
    if (target?.closest('button, a, input, select, textarea, [role="button"]')) return;

    // Never hijack drags on the native scrollbar track/thumb
    const rect = el.getBoundingClientRect();
    if (e.clientX - rect.left >= el.clientWidth) return;

    dragStateRef.current = {
      active: true,
      engaged: false,
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      startScrollTop: el.scrollTop,
    };
  }, []);

  const handlePointerMove = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      const drag = dragStateRef.current;
      if (!drag.active || e.pointerId !== drag.pointerId) return;
      const el = scrollRef.current;
      if (!el) return;

      const dx = e.clientX - drag.startX;
      const dy = e.clientY - drag.startY;

      if (!drag.engaged) {
        if (Math.abs(dy) < 5 && Math.abs(dx) < 5) return;
        // Let horizontal mouse drag select text normally; vertical drag pulls the log list
        if (Math.abs(dy) > Math.abs(dx) * 1.25) {
          drag.engaged = true;
          try {
            el.setPointerCapture(e.pointerId);
          } catch {
            // Ignore capture errors on synthetic events
          }
          window.getSelection()?.removeAllRanges();
        } else {
          drag.active = false;
          return;
        }
      }

      if (drag.engaged) {
        el.scrollTop = drag.startScrollTop - dy;
        updateScrollState();
      }
    },
    [updateScrollState]
  );

  const endDrag = useCallback((e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragStateRef.current;
    if (!drag.active || e.pointerId !== drag.pointerId) return;
    const el = scrollRef.current;
    if (drag.engaged && el) {
      try {
        if (el.hasPointerCapture(e.pointerId)) {
          el.releasePointerCapture(e.pointerId);
        }
      } catch {
        // Ignore release errors
      }
    }
    drag.active = false;
    drag.engaged = false;
  }, []);

  const scrollToTop = useCallback(() => {
    scrollRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const scrollToBottom = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
  }, []);

  return {
    scrollRef,
    scrollState,
    scrollHandlers: {
      onScroll: updateScrollState,
      onPointerDown: handlePointerDown,
      onPointerMove: handlePointerMove,
      onPointerUp: endDrag,
      onPointerCancel: endDrag,
    },
    scrollToTop,
    scrollToBottom,
  };
}
