import { ButtonBase } from "@mui/material";
import type { CSSProperties, ReactNode } from "react";

export function Segment<T extends string>({
  label,
  value,
  options,
  onChange,
  disabled,
  underline,
}: {
  label: string;
  value: T;
  options: readonly { value: T; label: ReactNode }[];
  onChange: (value: T) => void;
  disabled?: boolean;
  underline?: boolean;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className={underline ? "segment segment-underline" : "segment"}
      style={
        {
          "--items": options.length,
          "--selected": options.findIndex((item) => item.value === value),
        } as CSSProperties
      }
    >
      {options.map((option) => (
        <ButtonBase
          key={option.value}
          disableRipple
          disabled={disabled}
          aria-pressed={value === option.value}
          onClick={() => {
            if (option.value !== value) onChange(option.value);
          }}
        >
          {option.label}
        </ButtonBase>
      ))}
    </div>
  );
}
