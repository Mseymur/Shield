import React, { useId } from 'react';

// Null mark: a room drawn as square brackets, with the person inside as Nothing's red dot: [ • ].
// Below 40px the strokes thicken and the dot grows so the brackets survive favicon sizes.
const LARGE = { stroke: 64, x: 286, arm: 100, top: 262, bottom: 762, dot: 86 };
const SMALL = { stroke: 104, x: 236, arm: 128, top: 222, bottom: 802, dot: 118 };
const SMALL_BELOW_PX = 40;

export const roomPath = ({ x, arm, top, bottom }) =>
  `M${x + arm} ${top}H${x}V${bottom}H${x + arm}M${1024 - x - arm} ${top}H${1024 - x}V${bottom}H${1024 - x - arm}`;

const NullMark = ({ size }) => {
  const g = size < SMALL_BELOW_PX ? SMALL : LARGE;
  return (
    <svg className="logo-mark logo-null" width={size} height={size} viewBox="0 0 1024 1024" aria-hidden="true">
      <path d={roomPath(g)} fill="none" stroke="var(--color-mark)" strokeWidth={g.stroke} strokeLinecap="square" />
      <circle cx="512" cy="512" r={g.dot} fill="var(--color-mark-signal)" />
    </svg>
  );
};

// Quiet Room mark: arched doorway with a keyhole cut-out, standing on a threshold.
const QuietMark = ({ size }) => {
  const maskId = `keyhole-${useId()}`;
  return (
    <svg className="logo-mark logo-quiet" width={size} height={size * (72 / 64)} viewBox="0 0 64 72" aria-hidden="true">
      <defs>
        <mask id={maskId}>
          <rect width="64" height="72" fill="#fff" />
          <circle cx="32" cy="33" r="9" fill="#000" />
          <path d="M27 38h10l3 16H24z" fill="#000" />
        </mask>
      </defs>
      <g fill="var(--color-mark)">
        <path d="M10 63V30C10 16.7 19.8 6 32 6s22 10.7 22 24v33z" mask={`url(#${maskId})`} />
        <rect x="4" y="64" width="56" height="6" rx="1.5" />
      </g>
    </svg>
  );
};

// Both marks render; tokens.css/components.css show the one for the active brand.
const Logo = ({ size = 28, title }) => (
  <span className="logo" role={title ? 'img' : undefined} aria-label={title} aria-hidden={title ? undefined : true}>
    <NullMark size={size} />
    <QuietMark size={size} />
  </span>
);

export default Logo;
