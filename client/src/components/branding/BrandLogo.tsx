import { useId, useState } from 'react';
import { cn } from '@/lib/core-utils';

export const DEFAULT_PANEL_NAME = 'Sable';

export const KEEPER_DEFAULT_FAVICON_DATA_URL =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 40 40'%3E%3Cdefs%3E%3ClinearGradient id='bg' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%23060b10'/%3E%3Cstop offset='100%25' stop-color='%2309181f'/%3E%3C/linearGradient%3E%3ClinearGradient id='s1' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%236ee7b7'/%3E%3Cstop offset='100%25' stop-color='%230d9488'/%3E%3C/linearGradient%3E%3ClinearGradient id='s2' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0%25' stop-color='%232dd4bf'/%3E%3Cstop offset='100%25' stop-color='%2306b6d4'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect x='1.5' y='1.5' width='37' height='37' rx='10' fill='url(%23bg)' stroke='%2334d399' stroke-opacity='0.48' stroke-width='1.5'/%3E%3Cpath d='M29 9.5H15.2L11 13.7V17.6L18.2 20.4L20.9 17L15.7 15V13.8H26.7Z' fill='url(%23s1)'/%3E%3Cpath d='M11 30.5H24.8L29 26.3V22.4L21.8 19.6L19.1 23L24.3 25V26.2H13.3Z' fill='url(%23s2)'/%3E%3C/svg%3E";

export function KeeperLogoMark({ className }: { className?: string }) {
  const uid = useId().replace(/:/g, '');
  const bgId = `sable-bg-${uid}`;
  const glowId = `sable-glow-${uid}`;
  const blade1Id = `sable-blade1-${uid}`;
  const blade2Id = `sable-blade2-${uid}`;

  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={cn('h-full w-full shrink-0', className)}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={bgId} x1="4" y1="2" x2="36" y2="38" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#070d12" />
          <stop offset="55%" stopColor="#09151c" />
          <stop offset="100%" stopColor="#050b0f" />
        </linearGradient>
        <radialGradient id={glowId} cx="0" cy="0" r="1" gradientUnits="userSpaceOnUse" gradientTransform="translate(20 19) rotate(42) scale(20)">
          <stop offset="0%" stopColor="#14b8a6" stopOpacity="0.26" />
          <stop offset="100%" stopColor="#06b6d4" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={blade1Id} x1="11" y1="9" x2="29" y2="21" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#6ee7b7" />
          <stop offset="55%" stopColor="#34d399" />
          <stop offset="100%" stopColor="#0d9488" />
        </linearGradient>
        <linearGradient id={blade2Id} x1="11" y1="19" x2="29" y2="31" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2dd4bf" />
          <stop offset="55%" stopColor="#06b6d4" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
      </defs>

      <rect
        x="1"
        y="1"
        width="38"
        height="38"
        rx="10.5"
        fill={`url(#${bgId})`}
        stroke={`url(#${blade1Id})`}
        strokeOpacity="0.48"
        strokeWidth="1.25"
      />
      <rect x="2" y="2" width="36" height="36" rx="9.5" fill={`url(#${glowId})`} />

      {/* Sable sculpted interlocking S-prism fallback mark */}
      <path d="M29 9.5H15.2L11 13.7V17.6L18.2 20.4L20.9 17L15.7 15V13.8H26.7Z" fill={`url(#${blade1Id})`} />
      <path d="M11 30.5H24.8L29 26.3V22.4L21.8 19.6L19.1 23L24.3 25V26.2H13.3Z" fill={`url(#${blade2Id})`} />
      <circle cx="20" cy="20" r="0.9" fill="#99f6e4" fillOpacity="0.55" />
    </svg>
  );
}

interface BrandMarkProps {
  logoUrl?: string | null;
  panelName?: string;
  size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl';
  className?: string;
}

const SIZE_CLASSES: Record<NonNullable<BrandMarkProps['size']>, string> = {
  xs: 'h-6 w-6 rounded-md',
  sm: 'h-10 w-10 rounded-xl',
  md: 'h-12 w-12 rounded-xl',
  lg: 'h-16 w-16 rounded-2xl',
  xl: 'h-20 w-20 rounded-2xl',
};

export function BrandMark({ logoUrl, panelName = DEFAULT_PANEL_NAME, size = 'md', className }: BrandMarkProps) {
  const [failedUrl, setFailedUrl] = useState<string | null>(null);
  const showCustom = Boolean(logoUrl && failedUrl !== logoUrl);

  if (showCustom && logoUrl) {
    return (
      <span
        className={cn(
          'relative inline-flex shrink-0 items-center justify-center overflow-hidden drop-shadow-[0_4px_14px_rgba(16,185,129,0.28)]',
          SIZE_CLASSES[size],
          className,
        )}
      >
        <img
          src={logoUrl}
          alt={panelName}
          onError={() => setFailedUrl(logoUrl)}
          className="h-full w-full object-contain"
        />
      </span>
    );
  }

  return (
    <span
      className={cn(
        'relative inline-flex shrink-0 items-center justify-center overflow-hidden shadow-[0_0_22px_-6px_rgba(16,185,129,0.5)]',
        SIZE_CLASSES[size],
        className,
      )}
    >
      <KeeperLogoMark />
    </span>
  );
}

export function applyBrandingToDocument(
  panelName: string,
  logoUrl?: string | null,
  logoMime?: string | null,
) {
  if (typeof document === 'undefined') return;

  const cleanName = panelName.trim() || DEFAULT_PANEL_NAME;
  document.title = cleanName;

  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    ?? document.querySelector<HTMLLinkElement>('link[rel="shortcut icon"]');

  if (!link) {
    link = document.createElement('link');
    link.rel = 'icon';
    document.head.appendChild(link);
  }

  if (logoUrl) {
    if (logoMime) {
      link.type = logoMime;
    } else if (logoUrl.startsWith('data:image/png')) {
      link.type = 'image/png';
    } else if (logoUrl.startsWith('data:image/webp')) {
      link.type = 'image/webp';
    } else if (logoUrl.startsWith('data:image/svg') || logoUrl.includes('.svg')) {
      link.type = 'image/svg+xml';
    } else {
      link.removeAttribute('type');
    }
    link.href = logoUrl;
  } else {
    link.type = 'image/svg+xml';
    link.href = KEEPER_DEFAULT_FAVICON_DATA_URL;
  }
}
