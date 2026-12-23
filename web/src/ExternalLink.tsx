import type { ComponentChildren } from "preact";

/** Opens in a new tab: leaving the page would lose a cold key that is not saved yet. */
export const ExternalLink = (props: { href: string; class?: string; children: ComponentChildren }) => (
  <a target="_blank" rel="noreferrer" {...props} />
);
