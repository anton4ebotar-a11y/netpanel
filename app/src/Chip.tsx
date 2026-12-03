import type { Route } from "./types";
import { MODE_RU } from "./util";

export function RouteChip({ r }: { r: Pick<Route, "mode" | "target"> }) {
  return <span className={`chip ${r.mode}`}>{MODE_RU[r.mode]}{r.target ? ` · ${r.target}` : ""}</span>;
}
