import { ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import type { CheckStatus } from "@luregate/core";

// Layer the panes along the second axis of the isometric grid.
export function GateArt({ status }: { status: CheckStatus }) {
  const Mark = { fail: ShieldX, pass: ShieldCheck, incomplete: ShieldAlert }[status];
  return <svg className="gate-art" viewBox="0 0 540 270" fill="none" aria-hidden="true">
    <defs>
      <pattern id="grid" width="56" height="22" patternUnits="userSpaceOnUse">
        <path d="M0 11 28 0 56 11 28 22Z" stroke="currentColor" strokeOpacity=".15" strokeWidth=".65" />
        <circle cx="28" cy="0" r="1" fill="currentColor" opacity=".8" />
      </pattern>
      <radialGradient id="fade">
        <stop offset=".25" stopColor="white" />
        <stop offset="1" stopColor="white" stopOpacity="0" />
      </radialGradient>
      <mask id="horizon"><ellipse cx="288" cy="170" rx="295" ry="180" fill="url(#fade)" /></mask>
      <linearGradient id="glass" x1=".05" y1="0" x2="1" y2=".84">
        <stop stopColor="white" stopOpacity=".27"/>
        <stop offset=".18" stopColor="currentColor" stopOpacity=".12"/>
        <stop offset=".36" stopColor="white" stopOpacity=".08"/>
        <stop offset=".37" stopColor="currentColor" stopOpacity=".04"/>
        <stop offset=".62" stopColor="#0d0d10" stopOpacity=".64"/>
        <stop offset=".83" stopColor="currentColor" stopOpacity=".2"/>
        <stop offset="1" stopColor="white" stopOpacity=".16"/>
      </linearGradient>
      <linearGradient id="rim" x1=".15" y1="0" x2=".82" y2="1">
        <stop stopColor="white" /><stop offset=".22" stopColor="currentColor" />
        <stop offset=".46" stopColor="white" stopOpacity=".2" />
        <stop offset=".71" stopColor="currentColor" />
        <stop offset=".95" stopColor="white" />
      </linearGradient>
      <linearGradient id="edge">
        <stop stopColor="white" stopOpacity=".8"/>
        <stop offset=".1" stopColor="currentColor" stopOpacity=".42"/>
        <stop offset=".9" stopColor="currentColor" stopOpacity=".08"/>
        <stop offset="1" stopColor="white" stopOpacity=".7"/>
      </linearGradient>
      <filter id="light" x="-80%" y="-80%" width="260%" height="260%">
        <feGaussianBlur stdDeviation="4" />
      </filter>
      <filter id="bloom" x="-80%" y="-200%" width="260%" height="500%">
        <feGaussianBlur stdDeviation="13" />
      </filter>
      <rect id="pane" width="136" height="146" rx="19" />
      <g id="sheet">
        <use href="#pane" x="-7" y="-5" fill="#17171b" fillOpacity=".61" stroke="url(#edge)" />
        <use href="#pane" x="-4" y="-3" stroke="url(#edge)" strokeWidth="5" opacity=".4"/>
        <use href="#pane" fill="#100e13" fillOpacity=".62" stroke="currentColor" strokeWidth="2"/>
        <use href="#pane" fill="url(#glass)" stroke="url(#rim)" strokeWidth="1.25"/>
        <rect x="4" y="4" width="128" height="138" rx="16" stroke="url(#rim)" strokeOpacity=".33"/>
        <path d="M0 50V19Q0 0 19 0H44M136 98V127Q136 146 117 146H88" stroke="white" strokeOpacity=".8"/>
      </g>
      <path id="traces" d="M0 132 112 176 168 154 224 176 M28 220 84 198 140 220 196 198 M84 110 196 154 M308 176 392 143 448 165 560 121 M280 143 448 77 476 88 560 55 M336 110 392 88 420 99 532 55" />
      <g id="pin">
        <circle r="6" fill="currentColor" filter="url(#light)"/>
        <circle r="2.5" fill="currentColor" stroke="white" strokeWidth=".8"/>
      </g>
    </defs>
    <g mask="url(#horizon)">
      <rect width="540" height="270" fill="url(#grid)" />
      <use href="#traces" stroke="currentColor" strokeWidth="4" opacity=".7" filter="url(#light)" />
      <use href="#traces" stroke="currentColor" strokeWidth="1.1"/>
      <use href="#pin" x="112" y="176" /><use href="#pin" x="140" y="220" />
      <use href="#pin" x="392" y="143" /><use href="#pin" x="448" y="77" />
      <use href="#pin" x="448" y="165" /><use href="#pin" x="84" y="110" />
    </g>
    <ellipse cx="269" cy="209" rx="101" ry="21" fill="currentColor" opacity=".3" filter="url(#bloom)"/>
    <use href="#sheet" transform="translate(152 69) skewY(-21.45)" opacity=".55"/>
    <use href="#sheet" transform="translate(194 85.5) skewY(-21.45)" opacity=".8"/>
    <g transform="translate(236 102) skewY(-21.45)">
      <use href="#pane" stroke="currentColor" strokeWidth="6" filter="url(#light)" opacity=".82" />
      <use href="#sheet" />
      <Mark x="30" y="35" size="76" strokeWidth={4} filter="url(#bloom)" />
      <Mark x="30" y="35" size="76" strokeWidth={2} filter="url(#light)" />
      <Mark x="30" y="35" size="76" strokeWidth={1.35} />
      <Mark x="30" y="35" size="76" stroke="white" opacity=".82" strokeWidth={.85} />
    </g>
  </svg>;
}
