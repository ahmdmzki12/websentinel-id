import * as React from "react";
import * as SelectPrimitive from "@radix-ui/react-select";
import { Check, ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";

const EMPTY_SENTINEL = "__ws_empty__";

export interface SelectOption {
  value: string;
  label: string;
  hint?: string;
}

export interface SelectProps {
  id?: string;
  value: string;
  onValueChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
  ariaLabel?: string;
  className?: string;
  disabled?: boolean;
}

export function Select({
  id,
  value,
  onValueChange,
  options,
  placeholder = "Pilih opsi...",
  ariaLabel,
  className,
  disabled = false,
}: SelectProps) {
  const internalValue = value === "" ? EMPTY_SENTINEL : value;

  return (
    <SelectPrimitive.Root
      value={internalValue}
      onValueChange={(next) => onValueChange(next === EMPTY_SENTINEL ? "" : next)}
      disabled={disabled}
    >
      <SelectPrimitive.Trigger
        id={id}
        aria-label={ariaLabel}
        className={cn(
          "group inline-flex h-9 sm:h-8 w-full items-center justify-between gap-2 rounded-[6px] border border-line-strong bg-panel px-3 text-[13px] font-normal text-ink transition-colors duration-150 hover:border-ink-3 focus:border-brand focus:outline-none data-[state=open]:border-brand disabled:pointer-events-none disabled:opacity-50 cursor-pointer",
          className,
        )}
      >
        <span className="truncate text-left">
          <SelectPrimitive.Value placeholder={placeholder} />
        </span>
        <SelectPrimitive.Icon asChild>
          <ChevronDown
            className="w-3.5 h-3.5 shrink-0 text-ink-3 transition-transform duration-150 group-hover:text-ink-2 group-data-[state=open]:rotate-180 group-data-[state=open]:text-brand"
            strokeWidth={1.75}
            aria-hidden="true"
          />
        </SelectPrimitive.Icon>
      </SelectPrimitive.Trigger>

      <SelectPrimitive.Portal>
        <SelectPrimitive.Content
          position="popper"
          sideOffset={4}
          align="start"
          className="surface-popover z-[70] min-w-[var(--radix-select-trigger-width)] max-w-[min(92vw,360px)] overflow-hidden p-1 text-ink"
        >
          <SelectPrimitive.Viewport className="max-h-[280px] overflow-y-auto space-y-0.5">
            {options.map((opt) => {
              const itemVal = opt.value === "" ? EMPTY_SENTINEL : opt.value;
              return (
                <SelectPrimitive.Item
                  key={itemVal}
                  value={itemVal}
                  className="relative flex w-full cursor-pointer select-none items-center justify-between gap-2.5 rounded-[5px] px-2.5 py-1.5 text-[13px] text-ink-2 outline-none transition-colors data-[highlighted]:bg-panel-raised data-[highlighted]:text-ink data-[state=checked]:text-ink data-[state=checked]:font-medium"
                >
                  <div className="min-w-0 flex-1">
                    <SelectPrimitive.ItemText>{opt.label}</SelectPrimitive.ItemText>
                    {opt.hint && (
                      <span className="block text-[11px] text-ink-3 truncate">{opt.hint}</span>
                    )}
                  </div>
                  <SelectPrimitive.ItemIndicator className="inline-flex items-center justify-center shrink-0 text-brand">
                    <Check className="w-3.5 h-3.5" strokeWidth={2} aria-hidden="true" />
                  </SelectPrimitive.ItemIndicator>
                </SelectPrimitive.Item>
              );
            })}
          </SelectPrimitive.Viewport>
        </SelectPrimitive.Content>
      </SelectPrimitive.Portal>
    </SelectPrimitive.Root>
  );
}

/** Backwards-compatible alias while migrating pages. */
export const GlassSelect = Select;
export type GlassSelectProps = SelectProps;
