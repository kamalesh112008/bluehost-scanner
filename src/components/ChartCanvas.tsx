import { useEffect, useRef } from 'react';
import Chart, { type ChartConfiguration, type ChartType } from 'chart.js/auto';

export function ChartCanvas<TType extends ChartType = ChartType>({
  config,
  className = 'h-64 w-full',
}: {
  config: ChartConfiguration<TType>;
  className?: string;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const chartRef = useRef<Chart | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    if (chartRef.current) {
      chartRef.current.destroy();
    }

    chartRef.current = new Chart(canvas, config as ChartConfiguration);

    return () => {
      if (chartRef.current) {
        chartRef.current.destroy();
        chartRef.current = null;
      }
    };
  }, [config]);

  return (
    <div className={`relative ${className}`}>
      <canvas ref={canvasRef} />
    </div>
  );
}
