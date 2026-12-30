import { useState, type MouseEvent } from "react";

// Mount the MUI popover only for the active row. Keep its anchor through
// the exit animation so focus returns to the same trigger.
export function useRowMenu() {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const [open, setOpen] = useState(false);
  const close = () => setOpen(false);
  return {
    trigger: {
      "aria-haspopup": "menu" as const,
      "aria-expanded": open,
      onClick(event: MouseEvent<HTMLElement>) {
        setAnchor(event.currentTarget);
        setOpen(true);
      },
    },
    menu: anchor && {
      anchorEl: anchor,
      open,
      onClose: close,
      onTransitionExited: () => {
        if (!open) setAnchor(null);
      },
    },
    close,
  };
}
