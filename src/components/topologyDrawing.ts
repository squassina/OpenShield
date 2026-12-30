import type { NetworkDevice } from '../types/openshield';

export type NodeStatusKind = 'nominal' | 'attention' | 'isolated';

export const DARK_STATUS_STYLE: Record<
  NodeStatusKind,
  { stroke: string; edge: string; text: string; dot: string; badgeBg: string }
> = {
  nominal: {
    stroke: '#10b981',
    edge: '#10b981',
    text: '#34d399',
    dot: '#10b981',
    badgeBg: '#064e3b',
  },
  attention: {
    stroke: '#f59e0b',
    edge: '#f59e0b',
    text: '#fbbf24',
    dot: '#f59e0b',
    badgeBg: '#78350f',
  },
  isolated: {
    stroke: '#ef4444',
    edge: '#ef4444',
    text: '#f87171',
    dot: '#ef4444',
    badgeBg: '#7f1d1d',
  },
};

export const LIGHT_STATUS_STYLE: Record<
  NodeStatusKind,
  { stroke: string; edge: string; text: string; dot: string; badgeBg: string }
> = {
  nominal: {
    stroke: '#059669',
    edge: '#059669',
    text: '#047857',
    dot: '#059669',
    badgeBg: '#ecfdf5',
  },
  attention: {
    stroke: '#d97706',
    edge: '#d97706',
    text: '#b45309',
    dot: '#d97706',
    badgeBg: '#fef3c7',
  },
  isolated: {
    stroke: '#dc2626',
    edge: '#dc2626',
    text: '#b91c1c',
    dot: '#dc2626',
    badgeBg: '#fee2e2',
  },
};

export const MIN_SCALE = 0.25;
export const MAX_SCALE = 2.5;
export const ZOOM_STEP = 1.2;

export function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export function truncateLabel(text: string, maxLen: number): string {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen - 1)}…`;
}

export function cubicPath(x1: number, y1: number, x2: number, y2: number): string {
  const dx = Math.abs(x2 - x1) * 0.48;
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

export function bypassCol1Path(
  sx: number,
  sy: number,
  topY: number,
  spineX: number,
  tx: number,
  ty: number,
): string {
  const entryX = sx + 28;
  const r = 8;
  // Route smoothly from Segment Hub -> up to bypass lane above col 0 -> across to spineX -> down -> into target
  if (Math.abs(sy - topY) < 16) {
    return `M ${sx} ${sy} L ${spineX - r} ${sy} Q ${spineX} ${sy} ${spineX} ${sy + r} L ${spineX} ${ty - r} Q ${spineX} ${ty} ${spineX + r} ${ty} L ${tx} ${ty}`;
  }
  return [
    `M ${sx} ${sy}`,
    `L ${entryX - r} ${sy}`,
    `Q ${entryX} ${sy} ${entryX} ${sy - r}`,
    `L ${entryX} ${topY + r}`,
    `Q ${entryX} ${topY} ${entryX + r} ${topY}`,
    `L ${spineX - r} ${topY}`,
    `Q ${spineX} ${topY} ${spineX} ${topY + r}`,
    `L ${spineX} ${ty - r}`,
    `Q ${spineX} ${ty} ${spineX + r} ${ty}`,
    `L ${tx} ${ty}`,
  ].join(' ');
}

export function getDeviceStatus(dev: NetworkDevice): NodeStatusKind {
  if (dev.status === 'isolated') return 'isolated';
  if (dev.status === 'attention' || dev.riskScore >= 60) return 'attention';
  return 'nominal';
}

export function getDeviceTypeBadge(type: NetworkDevice['deviceType']): string {
  if (type === 'router') return 'GW';
  if (type === 'server') return 'SRV';
  if (type === 'iot') return 'IoT';
  if (type === 'mobile') return 'MOB';
  return 'PC';
}
