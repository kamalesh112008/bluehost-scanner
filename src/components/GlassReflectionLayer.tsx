import { useEffect, useState } from 'react';

interface Flare {
  id: number;
  x: number;
  y: number;
  size: number;
}

let nextFlareId = 1;

export function GlassReflectionLayer() {
  const [flares, setFlares] = useState<Flare[]>([]);

  useEffect(() => {
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) return;

    function handlePointerDown(e: PointerEvent) {
      const target = e.target as HTMLElement | null;
      if (!target) return;

      const interactive = target.closest(
        'button, a, label, [role="button"], .glass-panel, .ios-glass-card, .glass-option, tr'
      ) as HTMLElement | null;
      if (!interactive) return;

      // Measure approximate element size so the glass sheen feels proportional
      const rect = interactive.getBoundingClientRect();
      const base = Math.max(90, Math.min(260, Math.max(rect.width, rect.height) * 0.72));
      const id = nextFlareId++;
      setFlares((prev) => [...prev.slice(-5), { id, x: e.clientX, y: e.clientY, size: base }]);

      // Optional intra-element specular sweep if element opts into glass-sheen-host
      if (interactive.classList.contains('glass-panel') || interactive.classList.contains('ios-glass-card') || interactive.classList.contains('glass-option')) {
        interactive.classList.remove('bhs-reflect-active');
        void interactive.offsetWidth;
        interactive.classList.add('bhs-reflect-active');
        window.setTimeout(() => {
          interactive.classList.remove('bhs-reflect-active');
        }, 560);
      }

      window.setTimeout(() => {
        setFlares((prev) => prev.filter((f) => f.id !== id));
      }, 620);
    }

    document.addEventListener('pointerdown', handlePointerDown, { passive: true });
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
    };
  }, []);

  if (flares.length === 0) return null;

  return (
    <div className="fixed inset-0 z-[100] pointer-events-none overflow-hidden" aria-hidden="true">
      {flares.map((flare) => (
        <span
          key={flare.id}
          className="bhs-glass-flare"
          style={{
            left: `${flare.x}px`,
            top: `${flare.y}px`,
            width: `${flare.size}px`,
            height: `${flare.size}px`,
          }}
        />
      ))}
    </div>
  );
}
