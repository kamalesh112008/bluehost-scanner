import { useState } from 'react';

export const BACKGROUND_VIDEO_URL =
  'https://res.cloudinary.com/w3i1ydl0/video/upload/v1798645379/kling_20261230_VIDEO_create_a_s_6001_0_1.mp4';

const POSTER_IMAGE_URL = `${import.meta.env.BASE_URL}assets/aistudio/BlueHost_Scanner_Cybersecurity_Dashboard_57f107cd.png`;

export function BackgroundVideo({ overlayClass = 'bg-[#060D1F]/72' }: { overlayClass?: string }) {
  const [failed, setFailed] = useState(false);

  return (
    <div className="fixed inset-0 z-0 overflow-hidden pointer-events-none" aria-hidden="true">
      {!failed ? (
        <video
          src={BACKGROUND_VIDEO_URL}
          poster={POSTER_IMAGE_URL}
          autoPlay
          muted
          loop
          playsInline
          preload="auto"
          onError={() => setFailed(true)}
          className="h-full w-full object-cover object-center"
        />
      ) : (
        <img
          src={POSTER_IMAGE_URL}
          alt=""
          referrerPolicy="no-referrer"
          className="h-full w-full object-cover object-center"
        />
      )}
      <div className={`absolute inset-0 ${overlayClass}`} />
    </div>
  );
}
