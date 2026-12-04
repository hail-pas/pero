import { Fragment, useId } from "react";
import medallion from "../assets/identity-medallion.svg";
import "../styles/identity-graphic.css";

const orbits = [
  {
    name: "violet",
    home: {
      radius: 139,
      angle: 64,
    },
    auth: {
      radius: 134,
      angle: 59,
    },
    scale: 0.77,
    glimmerDelay: "-2.22s",
    trackColor: "light-dark(#9aa8dd, #727eab)",
    trackWidth: 1.33,
    trackOpacity: 0.86,
    colors: [
      "light-dark(#e0b0fa, #f6d7ff)",
      "light-dark(#a671d5, #d5a0ee)",
      "light-dark(#8855b8, #b581db)",
    ],
    glow: "light-dark(#c394e8, #d69bf1)",
    head: "M-5.56-6.44Q-6.04-9.05-4.72-10.63-3.9-11.9-2.58-11.83-1.33-13.08.33-12.43 2.12-13.03 3.3-11.81 4.91-11.75 5.4-10.04 6.26-8.47 5.48-6.41L5.03-3.91C4.51-1.31 2.55.59.08.6-2.46.62-4.59-1.3-4.99-3.99Z",
    coat: "M-3 2.43Q-.24 3.77 2.87 2.43C4.46 3.12 7.53 3.75 9.17 5.51 10.79 7.11 11.3 8.98 11.5 11.15 4.69 13.24-4.42 13.25-11.43 11.15-11.08 8.92-10.49 7.02-8.97 5.47-7.6 3.88-4.58 3.23-3 2.43Z",
    detail:
      "M-4.72-7.43Q-2.87-7.46-2.03-8.51-.64-7.58.49-8.78 1.86-8.06 2.85-9.05",
    seam: "M-2.83 3.32Q.05 5.22 2.95 3.18",
  },
  {
    name: "indigo",
    home: {
      radius: 177,
      angle: -46,
    },
    auth: {
      radius: 171,
      angle: -41,
    },
    scale: 0.98,
    glimmerDelay: "-0.16s",
    trackColor: "light-dark(#aab5dc, #626f9b)",
    trackWidth: 1.21,
    trackOpacity: 0.76,
    colors: [
      "light-dark(#aba8ff, #dcd5ff)",
      "light-dark(#6969df, #aaa4ff)",
      "light-dark(#5053bc, #8681e7)",
    ],
    glow: "light-dark(#8e93ff, #9b9aff)",
    head: "M-5.8-5.5C-6.5-10.36-3.74-12.37.08-12.48 3.74-12.6 5.89-10.39 5.6-6.4 5.57-4.79 5.61-2.94 6.32-1.89 5.27-1.29 4.33-1.05 3.73-1.2 2.62.13 1.55.66.06.66-1.43.66-2.62-.02-3.62-1.15-4.65-.98-5.5-1.1-6.46-1.64-5.78-2.98-5.63-4.13-5.8-5.5Z",
    coat: "M-3.45 2.36C-1.45 3.87 1.06 4.02 3.37 2.31 5.67 3.37 7.69 3.77 9.15 5.45 10.75 7.29 11.24 9.11 11.3 11.04 4.97 13.17-4.78 13.31-11.31 11.04-11.15 8.99-10.52 6.98-9.05 5.43-7.45 3.73-4.99 3.32-3.45 2.36Z",
    detail: "M-5.22-6.03C-2.27-6.67.74-8.07 2.07-10.06Q3.46-8.06 5.03-7.61",
    seam: "M-3.22 3.16Q-.2 5.79 3.23 3.17",
  },
  {
    name: "azure",
    home: {
      radius: 213,
      angle: 147,
    },
    auth: {
      radius: 204,
      angle: 150,
    },
    scale: 0.93,
    glimmerDelay: "-4.65s",
    trackColor: "light-dark(#b9c3e1, #555f89)",
    trackWidth: 1.09,
    trackOpacity: 0.71,
    colors: [
      "light-dark(#8dcfff, #c4eeff)",
      "light-dark(#438fdf, #78baf4)",
      "light-dark(#276cc6, #5592d8)",
    ],
    glow: "light-dark(#66acff, #6ab7ff)",
    head: "M-5.25-6.9Q-5.4-12.2 .2-12.3C3.8-12.3 5.7-10.1 5.2-6.5l-.4 2.4C4.35-1.2 2.5.35.15.4-2.45.42-4.47-1.6-4.87-4.16Z",
    coat: "M-2.85 2.42Q.02 4.16 2.88 2.42C4.32 3.12 7.8 3.68 9.35 5.68Q11 7.5 11.22 11.05Q6.17 12.85.1 12.85T-11.1 11.05Q-11 7.43-9.34 5.73C-7.94 3.97-4.49 3.29-2.85 2.42Z",
    detail: "M-4.95-7.5C-2.05-7.95-.8-8.38.62-10Q2.08-8.75 4.95-8.4",
    seam: "M-2.9 3.2Q.2 5.3 3.15 3.16",
  },
];

export function IdentityGraphic({
  variant = "home",
}: {
  variant?: "home" | "auth";
}) {
  const id = useId();
  const login = variant === "auth";
  const people = orbits.map((orbit) => {
    const { radius, angle } = orbit[variant];
    const radians = (angle * Math.PI) / 180;
    const x = 240 + radius * Math.cos(radians);
    const y = 240 + radius * Math.sin(radians);
    return {
      ...orbit,
      radius,
      transform: `translate(${x.toFixed(3)} ${y.toFixed(3)}) scale(${orbit.scale})`,
    };
  });

  return (
    <div
      className={`identity-graphic identity-graphic--${variant}`}
      aria-hidden="true"
    >
      <svg viewBox="0 0 480 480" focusable="false">
        <defs>
          <filter
            id={`${id}-glow`}
            x="-120%"
            y="-120%"
            width="340%"
            height="340%"
            colorInterpolationFilters="sRGB"
          >
            <feGaussianBlur stdDeviation="3.5" />
          </filter>
          <filter
            id={`${id}-shadow`}
            x="-60%"
            y="-70%"
            width="230%"
            height="260%"
          >
            <feGaussianBlur stdDeviation="10" />
          </filter>
          <filter
            id={`${id}-ambient`}
            x="-120%"
            y="-280%"
            width="350%"
            height="660%"
          >
            <feGaussianBlur stdDeviation="7" />
          </filter>
          {people.map(({ name, colors, head, coat }) => (
            <Fragment key={name}>
              <linearGradient
                id={`${id}-${name}-ink`}
                x1="0"
                y1="0"
                x2=".6"
                y2="1"
              >
                <stop stopColor={colors[0]} />
                <stop offset=".4" stopColor={colors[1]} />
                <stop offset="1" stopColor={colors[2]} />
              </linearGradient>
              <g id={`${id}-${name}`}>
                <path d={head} />
                <path d={coat} />
              </g>
            </Fragment>
          ))}
          <mask
            id={`${id}-tracks`}
            maskUnits="userSpaceOnUse"
            x="0"
            y="0"
            width="480"
            height="480"
          >
            <rect width="480" height="480" fill="white" />
            {people.map(({ name, transform }) => (
              <use
                key={name}
                href={`#${id}-${name}`}
                transform={transform}
                fill="black"
                stroke="black"
                strokeWidth="5.5"
                strokeLinejoin="round"
              />
            ))}
          </mask>
        </defs>
        <g fill="none" mask={`url(#${id}-tracks)`}>
          {people.map(
            ({ name, radius, trackColor, trackOpacity, trackWidth }, index) => (
              <Fragment key={name}>
                <circle
                  cx="240"
                  cy="240"
                  r={radius}
                  stroke={trackColor}
                  strokeOpacity={trackOpacity}
                  strokeWidth={trackWidth}
                />
                <circle
                  className="identity-graphic__ripple"
                  cx="240"
                  cy="240"
                  r={radius}
                  stroke="light-dark(#566bc0, #b8cbff)"
                  strokeWidth="1.55"
                  style={{ animationDelay: `${index * 0.68}s` }}
                />
              </Fragment>
            ),
          )}
        </g>
        <g transform={`translate(240 240) scale(${login ? 1 : 1.04})`}>
          <ellipse
            className="identity-graphic__ambient"
            cx="3"
            cy="73.5"
            rx="46"
            ry="5.5"
            transform="rotate(-8 3 73.5)"
            fill="light-dark(#758ab5, #04091b)"
            filter={`url(#${id}-ambient)`}
          />
          <g
            transform={`translate(0 -3.6) rotate(${login ? -20 : -13}) matrix(.945 -.014 .014 .972 0 0)`}
          >
            <rect
              className="identity-graphic__shadow"
              x="-67.5"
              y="-61"
              width="139"
              height="139"
              rx="31"
              fill="light-dark(#526897, #03071b)"
              filter={`url(#${id}-shadow)`}
            />
            <image href={medallion} x="-72" y="-72" width="144" height="150" />
          </g>
        </g>
        {people.map(({ name, transform, glimmerDelay, glow, detail, seam }) => (
          <g key={name} transform={transform}>
            <g
              className="identity-graphic__bloom"
              style={{ animationDelay: glimmerDelay }}
            >
              <use
                href={`#${id}-${name}`}
                fill={glow}
                stroke={glow}
                strokeWidth="1.9"
                filter={`url(#${id}-glow)`}
              />
            </g>
            <use href={`#${id}-${name}`} fill={`url(#${id}-${name}-ink)`} />
            <path
              d={detail}
              fill="none"
              stroke={glow}
              strokeWidth=".82"
              strokeLinecap="round"
              opacity=".8"
            />
            <path
              d={seam}
              fill="none"
              stroke="#f1f5ff"
              strokeWidth=".85"
              opacity=".68"
            />
            <path
              className="identity-graphic__glint"
              style={{ animationDelay: glimmerDelay }}
              d="M-8.3 6.7Q-7.1 4.9-4.7 4.35M-3.8-8.65Q-3.16-10.36-1.61-10.57"
              fill="none"
              stroke="white"
              strokeWidth="1.12"
              strokeLinecap="round"
            />
          </g>
        ))}
      </svg>
    </div>
  );
}
