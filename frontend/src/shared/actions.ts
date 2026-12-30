import type { Values } from "@/api/contracts";
import type { Field } from "@/components/forms/fields-form";
import type { Message } from "@/i18n";

// Only for writes that cannot change the inbox or approval counts. A queue
// can refresh its own cursor instead of reloading every panel on the page.
export type LocalRefresh = { refreshOnly: "page" | (() => void) };

export type Actions = {
  mutate: (
    endpoint: string,
    values?: Values,
    after?: (() => void) | { onRefreshed: () => void } | LocalRefresh,
    isCurrent?: () => boolean,
  ) => Promise<void>;
  ask: (
    title: Message,
    endpoint: string,
    values?: Values,
    description?: Message,
    after?: LocalRefresh,
  ) => void;
  editor: (
    title: Message,
    endpoint: string,
    fields: Field[],
    initial?: Values,
    values?: Values,
  ) => void;
};
