import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

/* --------------------------------------------------------------------------
   VerdictTag / Badge — restrained 4px forensic tags, never noisy rounded pills
   -------------------------------------------------------------------------- */
const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-[4px] border px-2 py-0.5 text-[11.5px] font-medium leading-tight tracking-tight whitespace-nowrap",
  {
    variants: {
      variant: {
        default: "border-line bg-panel-subtle text-ink",
        likely: "border-v-likely-border bg-v-likely-bg text-v-likely",
        suspected: "border-v-suspected-border bg-v-suspected-bg text-v-suspected",
        verified: "border-v-clear-border bg-v-clear-bg text-v-clear",
        cyan: "border-v-info-border bg-v-info-bg text-v-info",
        info: "border-v-info-border bg-v-info-bg text-v-info",
        violet: "border-v-violet-border bg-v-violet-bg text-v-violet",
        dangerSolid: "border-transparent bg-v-likely text-white font-semibold",
        neutral: "border-line bg-panel-subtle text-ink-2",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export const VerdictTag = Badge;

/* --------------------------------------------------------------------------
   StatusDot — 6px semantic indicator dot + crisp plain text (replaces pill spam)
   -------------------------------------------------------------------------- */
export type StatusTone = "clear" | "likely" | "suspected" | "info" | "violet" | "neutral";

const DOT_TONES: Record<StatusTone, string> = {
  clear: "bg-v-clear",
  likely: "bg-v-likely",
  suspected: "bg-v-suspected",
  info: "bg-v-info",
  violet: "bg-v-violet",
  neutral: "bg-ink-3",
};

export function StatusDot({
  tone = "neutral",
  label,
  pulse = false,
  className,
}: {
  tone?: StatusTone;
  label: React.ReactNode;
  pulse?: boolean;
  className?: string;
}) {
  return (
    <span className={cn("inline-flex items-center gap-2 text-xs text-ink-2 whitespace-nowrap", className)}>
      <span
        className={cn(
          "h-1.5 w-1.5 rounded-full shrink-0",
          DOT_TONES[tone],
          pulse ? "animate-pulse" : "",
        )}
        aria-hidden="true"
      />
      <span>{label}</span>
    </span>
  );
}

/* --------------------------------------------------------------------------
   ScoreMeter — 48x4 horizontal precision meter + tabular mono risk score
   -------------------------------------------------------------------------- */
export function ScoreMeter({
  score,
  showDenominator = false,
  className,
}: {
  score: number | null | undefined;
  showDenominator?: boolean;
  className?: string;
}) {
  const val = typeof score === "number" ? Math.max(0, Math.min(100, score)) : null;
  const barTone =
    val === null
      ? "bg-line-strong"
      : val >= 75
        ? "bg-v-likely"
        : val >= 45
          ? "bg-v-suspected"
          : "bg-v-clear";
  const textTone =
    val === null
      ? "text-ink-3"
      : val >= 75
        ? "text-v-likely"
        : val >= 45
          ? "text-v-suspected"
          : "text-ink";

  return (
    <div className={cn("inline-flex items-center gap-2.5", className)}>
      <div
        className="w-12 h-1 rounded-full bg-panel-raised overflow-hidden shrink-0"
        aria-hidden="true"
      >
        <div
          className={cn("h-full rounded-full transition-[width] duration-200", barTone)}
          style={{ width: `${val ?? 0}%` }}
        />
      </div>
      <span className={cn("font-mono text-xs font-semibold tabular-nums", textTone)}>
        {val === null ? "-" : val}
        {showDenominator && val !== null && <span className="text-ink-3 font-normal">/100</span>}
      </span>
    </div>
  );
}

/* --------------------------------------------------------------------------
   SegmentedControl — tactile unified tab/range switcher
   -------------------------------------------------------------------------- */
export function SegmentedControl<T extends string>({
  value,
  onChange,
  options,
  ariaLabel,
  size = "default",
  className,
}: {
  value: T;
  onChange: (val: T) => void;
  options: Array<{ value: T; label: string; count?: number }>;
  ariaLabel: string;
  size?: "sm" | "default";
  className?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={cn(
        "inline-flex items-center rounded-[6px] border border-line bg-panel-subtle p-0.5 max-w-full overflow-x-auto",
        className,
      )}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(opt.value)}
            className={cn(
              "inline-flex items-center gap-1.5 rounded-[4px] font-medium whitespace-nowrap transition-colors duration-150 cursor-pointer",
              size === "sm" ? "h-6 px-2 text-[11.5px]" : "h-7 px-2.5 text-xs",
              active
                ? "bg-panel text-ink border border-line-strong"
                : "border border-transparent text-ink-2 hover:text-ink",
            )}
          >
            <span>{opt.label}</span>
            {opt.count !== undefined && (
              <span
                className={cn(
                  "font-mono text-[10.5px] tabular-nums",
                  active ? "text-ink-2" : "text-ink-3",
                )}
              >
                {opt.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

/* --------------------------------------------------------------------------
   Kbd — clean mono keyboard shortcut hint
   -------------------------------------------------------------------------- */
export function Kbd({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <kbd
      className={cn(
        "inline-flex items-center justify-center rounded-[4px] border border-line bg-panel-subtle px-1.5 py-0.5 font-mono text-[11px] leading-none text-ink-3",
        className,
      )}
    >
      {children}
    </kbd>
  );
}

/* --------------------------------------------------------------------------
   NoticeBanner — subtle hairline feedback bar with semantic left border
   -------------------------------------------------------------------------- */
export function NoticeBanner({
  tone = "info",
  children,
  onDismiss,
  className,
}: {
  tone?: "clear" | "likely" | "suspected" | "info";
  children: React.ReactNode;
  onDismiss?: () => void;
  className?: string;
}) {
  const toneStyles: Record<string, string> = {
    clear: "border-line border-l-v-clear bg-v-clear-bg text-ink",
    likely: "border-line border-l-v-likely bg-v-likely-bg text-v-likely",
    suspected: "border-line border-l-v-suspected bg-v-suspected-bg text-ink",
    info: "border-line border-l-brand bg-brand-soft text-ink",
  };
  return (
    <div
      role={tone === "likely" ? "alert" : "status"}
      className={cn(
        "flex items-center justify-between gap-3 rounded-[6px] border border-l-[3px] px-3.5 py-2.5 text-[13px]",
        toneStyles[tone],
        className,
      )}
    >
      <div className="min-w-0 flex-1">{children}</div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          className="text-xs text-ink-3 hover:text-ink cursor-pointer shrink-0"
        >
          Tutup
        </button>
      )}
    </div>
  );
}

/* --------------------------------------------------------------------------
   PageHeader — consistent editorial top header for every page
   -------------------------------------------------------------------------- */
export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  className,
}: {
  eyebrow?: string;
  title: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <header
      className={cn(
        "flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-5 border-b border-line",
        className,
      )}
    >
      <div className="min-w-0 space-y-1">
        {eyebrow && <p className="eyebrow">{eyebrow}</p>}
        <h1 className="text-[22px] sm:text-[24px] leading-[1.2] font-semibold tracking-[-0.02em] text-ink">
          {title}
        </h1>
        {description && (
          <p className="text-[13.5px] leading-[1.5] text-ink-2 max-w-2xl">{description}</p>
        )}
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>
      )}
    </header>
  );
}

/* --------------------------------------------------------------------------
   Card / Panel — flat hairline container, zero blur, zero shadow
   -------------------------------------------------------------------------- */
export const Card = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement>
>(({ className, ...props }, ref) => (
  <div ref={ref} className={cn("surface-panel text-ink", className)} {...props} />
));
Card.displayName = "Card";

export function CardHeader({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("px-4 py-3.5 border-b border-line", className)} {...props} />;
}

export function CardTitle({
  className,
  ...props
}: React.HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h2
      className={cn("text-[13.5px] font-semibold tracking-[-0.01em] text-ink", className)}
      {...props}
    />
  );
}

export function CardContent({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-4", className)} {...props} />;
}

/* --------------------------------------------------------------------------
   Form Controls — 32px precision height, 6px radius, semantic borders
   -------------------------------------------------------------------------- */
export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      "flex h-9 sm:h-8 w-full rounded-[6px] border border-line-strong bg-panel px-3 py-1.5 text-[13px] text-ink placeholder:text-ink-3 transition-colors duration-150 hover:border-ink-3 focus:border-brand focus:outline-none disabled:opacity-50",
      className,
    )}
    {...props}
  />
));
Input.displayName = "Input";

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      "flex min-h-[84px] w-full rounded-[6px] border border-line-strong bg-panel px-3 py-2 text-[13px] text-ink placeholder:text-ink-3 transition-colors duration-150 hover:border-ink-3 focus:border-brand focus:outline-none disabled:opacity-50",
      className,
    )}
    {...props}
  />
));
Textarea.displayName = "Textarea";

export function Label({
  className,
  ...props
}: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return (
    <label
      className={cn("block text-[12px] font-medium text-ink-2 mb-1.5", className)}
      {...props}
    />
  );
}
