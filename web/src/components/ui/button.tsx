import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[6px] text-[13px] font-medium transition-colors duration-150 disabled:pointer-events-none disabled:opacity-45 cursor-pointer select-none",
  {
    variants: {
      variant: {
        default: "bg-primary-bg text-primary-fg hover:bg-primary-hover font-medium",
        accent: "bg-primary-bg text-primary-fg hover:bg-primary-hover font-medium",
        brand:
          "border border-brand-border bg-brand-soft text-brand hover:bg-brand hover:text-white",
        secondary:
          "border border-line-strong bg-panel text-ink hover:bg-panel-raised",
        outline:
          "border border-line bg-transparent text-ink-2 hover:text-ink hover:bg-panel-raised hover:border-line-strong",
        ghost: "text-ink-2 hover:bg-panel-raised hover:text-ink",
        danger:
          "border border-v-likely-border bg-v-likely-bg text-v-likely hover:bg-v-likely hover:text-white",
        verified:
          "border border-v-clear-border bg-v-clear-bg text-v-clear hover:bg-v-clear hover:text-white",
      },
      size: {
        sm: "h-7 px-2.5 text-xs",
        default: "h-8 px-3 text-[13px]",
        lg: "h-10 px-4 text-sm",
        icon: "h-8 w-8 p-0",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
  shortcut?: string;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, shortcut, children, type = "button", ...props }, ref) => {
    if (asChild) {
      return (
        <Slot ref={ref} className={cn(buttonVariants({ variant, size, className }))} {...props}>
          {children}
        </Slot>
      );
    }

    return (
      <button
        ref={ref}
        type={type}
        className={cn(buttonVariants({ variant, size, className }))}
        {...props}
      >
        {children}
        {shortcut && (
          <kbd
            className={cn(
              "ml-1 inline-flex items-center justify-center rounded-[4px] px-1 py-px font-mono text-[10px] leading-none",
              variant === "default" || variant === "accent"
                ? "bg-black/15 text-primary-fg/80 dark:bg-black/20"
                : "border border-line bg-panel-subtle text-ink-3",
            )}
          >
            {shortcut}
          </kbd>
        )}
      </button>
    );
  },
);
Button.displayName = "Button";
