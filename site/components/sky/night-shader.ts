// The night sky as a fragment shader: a moonlit sea of cloud under a sky of stars, in the colours of Lullaby's mark.
// Coordinates are CSS pixels with y going up from the bottom of the canvas.
//
// - Sky: the mark's gradient, #070b24 at the top to #2238c8 low down, with the moon's glow added.
// - Stars: one grid of small stars that twinkle, and a sparse grid of bright ones with diffraction spikes.
// - Moon: tonight's phase. uSun points from the moon to the sun (moon-phase.ts works it out from the date), so the
//   lit part is the sleeper's cream and gold and the rest shows faintly by earthshine. Seas and a fine grain give it a
//   surface, and its glow follows the lit edge and grows toward full moon.
// - Clouds: three layers of domain-warped fractal noise drifting left at different speeds, solid at the bottom and
//   fraying into wisps toward their top, with finer noise at the edges for a billowed outline. Each is shaded from
//   the moon: where density falls toward it the cloud faces the light, and thin edges glow, gold near the moon and
//   lavender far from it. Halftone screens shade the clouds' turned-away sides and break their edges into dots,
//   and stipple the moon's glow and the light over the cloud sea. A band of loose clouds brushes the moon's lower
//   limb and leaves the upper part of the disc clear for the annotation.
//
// Uniforms: uRes (CSS px), uScale (device px per CSS px), uTime (s), uMoon (centre x, y and radius, CSS px), uSea
// (height of the cloud sea's top, CSS px), uFloor (the colour the bottom edge melts into: the next section's), uSun
// (a unit vector from the moon toward the sun: x right, y up, z toward the viewer), uFade (where in each cloud layer's
// soft height its top starts to fade out: 0.9 normally, lower to fade over a wider stretch), uBand (1 to draw the loose clouds
// past the moon, less to thin them, 0 for none) and uCalm (a box, left, bottom, right, top in CSS px with y up, that the stars keep
// away from: the section's copy) and uSeed (added to each cloud layer's seed, so two scenes show different clouds).
//
// components/sky/render.ts runs the same code on the CPU for the social images. Change one, change the other.

export const vertexShader = `
attribute vec2 aPos;
void main() { gl_Position = vec4(aPos, 0.0, 1.0); }
`

export const fragmentShader = `
precision highp float;
uniform vec2 uRes;
uniform float uScale;
uniform float uTime;
uniform vec3 uMoon;
uniform float uSea;
uniform vec3 uFloor;
uniform vec3 uSun;
uniform float uBand;
uniform float uFade;
uniform vec4 uCalm;
uniform float uSeed;

const vec3 INK = vec3(0.027, 0.043, 0.141);
const vec3 SKY = vec3(0.059, 0.086, 0.278);
const vec3 DUSK = vec3(0.133, 0.220, 0.784);
const vec3 CREAM = vec3(1.0, 0.992, 0.969);
const vec3 GOLD = vec3(0.937, 0.812, 0.573);
const vec3 LAVENDER = vec3(0.561, 0.635, 1.0);

float hash(vec2 p) {
  p = fract(p * vec2(123.34, 456.21));
  p += dot(p, p + 45.32);
  return fract(p.x * p.y);
}

float noise(vec2 p) {
  vec2 i = floor(p);
  vec2 f = fract(p);
  vec2 u = f * f * (3.0 - 2.0 * f);
  return mix(mix(hash(i), hash(i + vec2(1.0, 0.0)), u.x), mix(hash(i + vec2(0.0, 1.0)), hash(i + vec2(1.0, 1.0)), u.x), u.y);
}

float fbm(vec2 p) {
  float v = 0.0;
  float a = 0.5;
  mat2 m = mat2(1.6, 1.2, -1.2, 1.6);
  for (int i = 0; i < 5; i++) {
    v += a * noise(p);
    p = m * p;
    a *= 0.5;
  }
  return v;
}

float field(vec2 p, float drift, float seed) {
  vec2 q = p + vec2(drift, 0.0);
  float warp = noise(q * 0.55 + vec2(seed, uTime * 0.015));
  return fbm(q + vec2(warp * 1.1, seed));
}

// A halftone screen at 45°: whether px falls inside a dot whose area follows tone (0 to 1), in cells of cell CSS px.
float halftone(vec2 px, float tone, float cell) {
  vec2 g = mat2(0.7071, 0.7071, -0.7071, 0.7071) * px / cell;
  float r = 0.72 * sqrt(clamp(tone, 0.0, 1.0));
  float aa = 0.8 / (cell * uScale);
  return smoothstep(r + aa, r - aa, length(fract(g) - 0.5));
}

// A cloud's colour and coverage, given its density d at px, the density d2 a step toward the moon, the coverage
// threshold and the body colour. The density difference shades each billow: where it falls toward the moon the
// cloud faces the light. Thin edges glow, gold near the moon and lavender far off. The turned-away sides are shaded
// with a dot screen, and the edge dissolves into dots of moonlit colour instead of a blur.
vec4 shadeCloud(vec2 px, float d, float d2, float cover, float dens, vec3 body) {
  float diffuse = clamp(0.5 + (d - d2) * 6.0, 0.0, 1.0);
  float md = length(uMoon.xy - px);
  float near = exp(-md / (uMoon.z * 4.0));
  vec3 light = mix(mix(LAVENDER, CREAM, 0.25) * 0.62, GOLD, near);
  float edge = 1.0 - smoothstep(cover + 0.02, cover + 0.16, d);
  vec3 col = mix(body * 0.8, mix(body * 1.7, light, 0.3 + 0.45 * near), diffuse);
  col += light * edge * (0.25 + 0.8 * near) * diffuse;
  col *= mix(1.0, 0.9, smoothstep(cover + 0.1, cover + 0.4, d));
  // Cloud in front of the moon is backlit, not a dark hole in it.
  col = mix(col, mix(GOLD, CREAM, 0.35) * 0.9, 0.5 * (1.0 - smoothstep(uMoon.z * 0.9, uMoon.z * 1.8, md)));
  float shadow = clamp((0.55 - diffuse) * 2.2, 0.0, 1.0) * dens;
  // The shaded side never goes darker than this, so no pocket of cloud reads as rock.
  vec3 shaded = max(body * 0.62, mix(uFloor, vec3(0.09, 0.13, 0.40), 0.6));
  col = mix(col, shaded, halftone(px, shadow * 0.38, 6.0) * 0.6);
  float fringe = smoothstep(cover - 0.07, cover, d) * (1.0 - dens);
  float dots = halftone(px, fringe * 0.9, 6.0) * 0.8;
  vec3 dotColour = mix(body * 1.6, light, 0.45 + 0.4 * near);
  float alpha = dens + (1.0 - dens) * dots;
  return vec4(mix(dotColour, col, dens / max(alpha, 0.0001)), alpha);
}

// One layer of the cloud sea: solid at the bottom, fraying into wisps toward its top.
vec4 clouds(vec2 px, float size, float speed, float seed, float top, float soft, vec3 body) {
  float h = (px.y - top) / soft;
  if (h > 2.0) return vec4(0.0);
  seed += uSeed;
  vec2 p = px / size * vec2(0.62, 1.0);
  float drift = uTime * speed;
  float d = field(p, drift, seed);
  // The cloud's top follows the noise itself (high density lifts it), so no layer begins on a straight line.
  float cover = 0.36 + 0.34 * smoothstep(-1.2, 1.2, h - 1.3 * (d - 0.5));
  // The finer noise fades in over the band around the edge, so the outline has no seam where it starts.
  float gate = 1.0 - smoothstep(0.1, 0.18, abs(d - cover));
  if (gate > 0.0) {
    d += gate * (0.16 * (noise(p * 5.0 + vec2(drift * 2.0, seed)) - 0.5) + 0.06 * (noise(p * 14.0 + seed) - 0.5));
  }
  float dens = smoothstep(cover, cover + 0.05, d);
  float fade = 1.0 - smoothstep(uFade, 2.0, h);
  dens *= fade;
  dens = max(dens, smoothstep(-1.0, -2.4, h));
  // Toward the moon, at full length away from it and shrinking to nothing at its centre, so the shading fades to
  // neutral there instead of flipping (which would leave a pinched dot where clouds cross the middle of the moon).
  vec2 toMoon = (uMoon.xy - px) / max(length(uMoon.xy - px), uMoon.z * 2.0);
  float d2 = field(p + toMoon * 0.09, drift, seed);
  vec4 c = shadeCloud(px, d, d2, cover, dens, body);
  return vec4(c.rgb, max(dens, c.a * fade));
}

// Loose clouds drifting through the sky in a band around \`centre\`, thinning out toward the left where the words sit.
// uBand is its strength: 0 where the scene wants none.
vec4 cloudlets(vec2 px, float centre, float spread, vec3 body) {
  if (uBand < 0.05) return vec4(0.0);
  // The band starts at the moon's limb and never crosses the disc.
  float limb = smoothstep(0.9, 1.05, length(px - uMoon.xy) / uMoon.z);
  if (limb <= 0.0) return vec4(0.0);
  float w = exp(-pow((px.y - centre) / spread, 2.0)) * smoothstep(uRes.x * 0.45, uRes.x * 0.7, px.x);
  if (w < 0.03) return vec4(0.0);
  vec2 p = px / 230.0 * vec2(0.5, 1.0);
  float drift = uTime * 0.02;
  float d = field(p, drift, 6.6);
  float cover = 0.7 - 0.1 * w;
  float gate = 1.0 - smoothstep(0.1, 0.18, abs(d - cover));
  if (gate > 0.0) {
    d += gate * 0.06 * (noise(p * 6.0 + vec2(drift * 2.0, 6.6)) - 0.5);
  }
  float dens = smoothstep(cover, cover + 0.05, d);
  vec2 toMoon = (uMoon.xy - px) / max(length(uMoon.xy - px), uMoon.z * 2.0);
  float d2 = field(p + toMoon * 0.09, drift, 6.6);
  vec4 c = shadeCloud(px, d, d2, cover, dens, body);
  return vec4(c.rgb, c.a * smoothstep(0.03, 0.4, w) * uBand * limb);
}

// The distance from p to the outside of a box (left, bottom, right, top), 0 inside it.
float sdBox(vec2 p, vec4 b) {
  vec2 d = max(vec2(b.x - p.x, b.y - p.y), vec2(p.x - b.z, p.y - b.w));
  return length(max(d, 0.0));
}

// calm is 0 inside the copy and 1 well clear of it: small stars dim to a third behind the words, spiked ones keep out.
// Spiked stars also keep clear of the moon's glow.
vec3 stars(vec2 px, float calm, float md) {
  vec3 s = vec3(0.0);
  vec2 cell = floor(px / 26.0);
  vec2 f = px - (cell + 0.5) * 26.0;
  float h = hash(cell);
  if (h > 0.7) {
    vec2 at = (vec2(hash(cell + 7.1), hash(cell + 3.7)) - 0.5) * 18.0;
    float r = 0.45 + 0.85 * hash(cell + 1.9);
    float twinkle = 0.6 + 0.4 * sin(uTime * (0.7 + 2.2 * hash(cell + 5.3)) + h * 40.0);
    float b = smoothstep(r + 0.9, r - 0.5, length(f - at)) * twinkle * (0.3 + 0.7 * hash(cell + 9.0));
    s += mix(CREAM, LAVENDER, 0.5 * hash(cell + 2.2)) * b * mix(0.3, 1.0, calm);
  }
  vec2 cell2 = floor(px / 150.0);
  vec2 f2 = px - (cell2 + 0.5) * 150.0;
  float h2 = hash(cell2 + 11.0);
  if (h2 > 0.55) {
    vec2 d = f2 - (vec2(hash(cell2 + 4.4), hash(cell2 + 8.8)) - 0.5) * 110.0;
    float twinkle = 0.65 + 0.35 * sin(uTime * (0.5 + hash(cell2)) + h2 * 20.0);
    float core = exp(-dot(d, d) / 2.4);
    float spikes = exp(-abs(d.x) * 0.9 - abs(d.y) * 0.22) + exp(-abs(d.y) * 0.9 - abs(d.x) * 0.22);
    s += mix(CREAM, GOLD, 0.6) * (core + 0.5 * spikes) * twinkle * calm * smoothstep(uMoon.z * 2.0, uMoon.z * 2.6, md);
  }
  return s;
}

void main() {
  vec2 px = gl_FragCoord.xy / uScale;
  float y = px.y / uRes.y;

  vec3 col = mix(DUSK * 0.6, SKY, smoothstep(0.0, 0.5, y));
  col = mix(col, INK, smoothstep(0.5, 1.0, y));

  float md = length(px - uMoon.xy);
  // The glow sits toward the lit side and grows with the lit fraction, (1 + uSun.z) / 2.
  vec2 glowAt = uMoon.xy + uSun.xy * uMoon.z * 0.55;
  float edge = max(length(px - glowAt) - uMoon.z * 0.45, 0.0);
  float glow = (0.2 * exp(-edge / (uMoon.z * 0.45)) + 0.08 * exp(-edge / (uMoon.z * 2.6))) * (0.8 + (1.0 + uSun.z) / 2.0);
  col += mix(GOLD, CREAM, 0.3) * glow;
  // The glow and the light over the cloud sea, stippled: a dot screen whose dots shrink away from the light.
  col += GOLD * 0.14 * halftone(px, (glow - 0.05) * 4.0 * smoothstep(uMoon.z * 1.02, uMoon.z * 1.3, md), 6.0);
  float horizon = smoothstep(uSea + 200.0, uSea + 30.0, px.y) * smoothstep(uSea - 30.0, uSea + 30.0, px.y);
  col = mix(col, LAVENDER * 0.5, halftone(px, horizon * 0.45, 6.0) * 0.25);

  float calm = smoothstep(0.0, 90.0, sdBox(px, uCalm));
  col += stars(px, calm, md) * smoothstep(uMoon.z * 1.02, uMoon.z * 1.8, md) * smoothstep(uSea * 0.7, uSea * 1.5, px.y);

  if (md < uMoon.z + 2.0) {
    vec2 n = (px - uMoon.xy) / uMoon.z;
    vec3 N = vec3(n, sqrt(max(0.0, 1.0 - dot(n, n))));
    float facing = dot(N, uSun);
    float day = smoothstep(-0.02, 0.1, facing);
    float seas = smoothstep(0.42, 0.62, fbm(n * 1.8 + 3.1));
    float grain = fbm(n * 9.0 + 1.3);
    float albedo = 1.0 - 0.18 * seas - 0.08 * grain;
    vec3 dayColour = mix(mix(GOLD, CREAM, 0.5), CREAM, smoothstep(0.7, 0.97, albedo)) * (0.92 + 0.14 * smoothstep(0.0, 0.5, facing));
    dayColour = mix(dayColour, CREAM, 0.35 * smoothstep(0.75, 1.0, length(n)) * day);
    vec3 earthshine = col * 0.62 + vec3(0.05, 0.06, 0.11) * (0.8 + 0.4 * albedo);
    vec3 mc = mix(earthshine, dayColour, day);
    col = mix(col, mc, smoothstep(uMoon.z + 0.8, uMoon.z - 0.8, md));
  }

  vec4 loose = cloudlets(px, uMoon.y - uMoon.z * 0.8, uMoon.z * 0.65, vec3(0.08, 0.11, 0.34));
  col = mix(col, loose.rgb, loose.a);
  vec4 far = clouds(px, 260.0, 0.010, 1.7, uSea + 70.0, 65.0, DUSK * 0.6);
  col = mix(col, far.rgb, far.a * 0.95);
  vec4 mid = clouds(px, 340.0, 0.016, 4.3, uSea + 40.0, 70.0, vec3(0.09, 0.13, 0.40));
  col = mix(col, mid.rgb, mid.a);
  vec4 near = clouds(px, 460.0, 0.024, 9.1, uSea - 40.0, 70.0, mix(uFloor * 1.4, vec3(0.09, 0.13, 0.40), 0.5));
  col = mix(col, near.rgb, near.a);

  col = mix(col, uFloor, smoothstep(90.0, 0.0, px.y));
  col = mix(col, INK, smoothstep(uRes.y - 70.0, uRes.y, px.y));
  col += (hash(gl_FragCoord.xy + fract(uTime)) - 0.5) / 255.0;
  gl_FragColor = vec4(col, 1.0);
}
`
