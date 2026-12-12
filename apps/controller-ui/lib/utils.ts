import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function hasSelectedText(target: EventTarget): boolean {
  if (!(target instanceof Node)) return false;
  const selection = target.ownerDocument?.getSelection();
  return Boolean(selection?.toString() && selection.containsNode(target, true));
}
