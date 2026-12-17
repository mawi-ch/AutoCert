import type { ComponentProps } from "react";

const VARIANTS = {
  primary: "bg-accent hover:bg-accent-hover text-white border-transparent",
  secondary: "bg-surface hover:bg-raised text-ink border-line-strong",
  ghost: "bg-transparent hover:bg-raised text-ink-muted hover:text-ink border-transparent",
  danger: "bg-bad hover:bg-bad-hover text-white border-transparent",
} as const;

const SIZES = {
  sm: "h-8 px-3 text-xs gap-1.5",
  md: "h-9 px-4 text-sm gap-2",
} as const;

/** Shared button: 32/36 px high, radius lg, one accent for the main action of a view. */
export const buttonClass = (variant: keyof typeof VARIANTS = "secondary", size: keyof typeof SIZES = "md") =>
  `inline-flex items-center justify-center whitespace-nowrap rounded-lg border font-semibold cursor-pointer transition-colors active:scale-[0.98] disabled:opacity-50 disabled:cursor-not-allowed ${VARIANTS[variant]} ${SIZES[size]}`;

export function Button({
  variant,
  size,
  className = "",
  type = "button",
  ...rest
}: ComponentProps<"button"> & { variant?: keyof typeof VARIANTS; size?: keyof typeof SIZES }) {
  return <button type={type} className={`${buttonClass(variant, size)} ${className}`} {...rest} />;
}
