export function BrandLogo({ size = 34, showText = true }: { size?: number; showText?: boolean }) {
  return (
    <div className="flex items-center gap-3 shrink-0">
      <svg
        width={size}
        height={size}
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="BlueHost Scanner shield logo"
        className="shrink-0"
      >
        <defs>
          <linearGradient id="bhsShieldStroke" x1="6" y1="3" x2="34" y2="37" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#22D3EE" />
            <stop offset="100%" stopColor="#2563EB" />
          </linearGradient>
          <linearGradient id="bhsShieldFill" x1="20" y1="4" x2="20" y2="36" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#142B59" />
            <stop offset="100%" stopColor="#081229" />
          </linearGradient>
        </defs>
        <path
          d="M20 3L34 8.5V19.5C34 27.6 28.2 33.8 20 37C11.8 33.8 6 27.6 6 19.5V8.5L20 3Z"
          fill="url(#bhsShieldFill)"
          stroke="url(#bhsShieldStroke)"
          strokeWidth="2.2"
          strokeLinejoin="round"
        />
        <path d="M10.5 16.5H29.5" stroke="#22D3EE" strokeWidth="1.5" strokeLinecap="round" strokeOpacity="0.9" />
        <rect x="15.5" y="18.5" width="9" height="8" rx="1.6" fill="#22D3EE" fillOpacity="0.16" stroke="#22D3EE" strokeWidth="1.4" />
        <path d="M17.5 18.5V16C17.5 14.62 18.62 13.5 20 13.5C21.38 13.5 22.5 14.62 22.5 16V18.5" stroke="#FFFFFF" strokeWidth="1.5" strokeLinecap="round" />
        <circle cx="20" cy="22.3" r="1.2" fill="#FFFFFF" />
      </svg>
      {showText && (
        <div className="leading-none whitespace-nowrap">
          <div className="font-display text-[15px] font-bold tracking-wide text-white">BLUEHOST</div>
          <div className="text-[11px] font-medium tracking-[0.22em] text-[#22D3EE] mt-0.5">SCANNER</div>
        </div>
      )}
    </div>
  );
}
