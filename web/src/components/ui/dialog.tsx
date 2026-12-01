import * as React from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { AlertCircle, Inbox, Loader2, X } from "lucide-react";
import { cn } from "@/lib/utils";

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;

export function DialogContent({
  className,
  children,
  title,
  description,
  ...props
}: React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content> & {
  title: string;
  description?: string;
}) {
  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay
        className="fixed inset-0 z-50 backdrop-blur-[2px]"
        style={{ backgroundColor: "var(--overlay-bg)" }}
      />
      <DialogPrimitive.Content
        className={cn(
          "surface-popover fixed left-1/2 top-1/2 z-50 w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 text-ink max-h-[88dvh] overflow-y-auto",
          className,
        )}
        {...props}
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-line">
          <div className="min-w-0">
            <DialogPrimitive.Title className="text-[15px] font-semibold tracking-[-0.01em] text-ink">
              {title}
            </DialogPrimitive.Title>
            {description && (
              <DialogPrimitive.Description className="text-[13px] text-ink-2 mt-1 leading-relaxed">
                {description}
              </DialogPrimitive.Description>
            )}
          </div>
          <DialogPrimitive.Close
            aria-label="Tutup dialog"
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-[6px] text-ink-3 hover:bg-panel-raised hover:text-ink transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" strokeWidth={1.75} />
          </DialogPrimitive.Close>
        </div>
        <div className="p-5">{children}</div>
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  );
}

export function DataStateBox({
  state,
  title,
  message,
  action,
}: {
  state: "loading" | "empty" | "error";
  title: string;
  message: string;
  action?: React.ReactNode;
}) {
  return (
    <div
      role={state === "error" ? "alert" : "status"}
      className={cn(
        "rounded-[10px] border p-5 text-left",
        state === "error"
          ? "border-v-likely-border bg-v-likely-bg"
          : "border-line bg-panel",
      )}
    >
      <div className="flex items-start gap-3">
        <div
          className={cn(
            "mt-0.5 shrink-0",
            state === "error"
              ? "text-v-likely"
              : state === "loading"
                ? "text-brand"
                : "text-ink-3",
          )}
        >
          {state === "loading" ? (
            <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
          ) : state === "error" ? (
            <AlertCircle className="w-4 h-4" strokeWidth={1.75} />
          ) : (
            <Inbox className="w-4 h-4" strokeWidth={1.75} />
          )}
        </div>
        <div className="min-w-0 flex-1">
          <p className="text-[13.5px] font-semibold text-ink">{title}</p>
          <p className="text-[13px] text-ink-2 mt-0.5 leading-relaxed">{message}</p>
          {state === "loading" && (
            <div className="mt-3.5 space-y-2 max-w-sm" aria-hidden="true">
              <div className="h-2 w-3/4 rounded-full skeleton-bar" />
              <div className="h-2 w-1/2 rounded-full skeleton-bar" />
            </div>
          )}
          {action && <div className="mt-3.5">{action}</div>}
        </div>
      </div>
    </div>
  );
}
