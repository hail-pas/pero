import type { Values } from "@/api/contracts";
import type { Field } from "@/components/forms/fields-form";
import type { Message } from "@/i18n";

export type Actions = {
  mutate: (
    endpoint: string,
    values?: Values,
    after?: (() => void) | { onRefreshed: () => void },
    isCurrent?: () => boolean,
  ) => Promise<void>;
  ask: (
    title: Message,
    endpoint: string,
    values?: Values,
    description?: Message,
  ) => void;
  editor: (
    title: Message,
    endpoint: string,
    fields: Field[],
    initial?: Values,
    values?: Values,
  ) => void;
};
