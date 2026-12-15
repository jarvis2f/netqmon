# NetQMon Controller UI

The Controller UI is a Vite application built with TypeScript, Tailwind CSS, React,
and shadcn/ui.

## Development

Install dependencies from the repository root:

```bash
pnpm install --frozen-lockfile
```

Run the development server against an existing collector (`NETQMON_UI_PROXY_TARGET`, default `http://127.0.0.1:3000`):

```bash
pnpm --filter @netqmon/controller-ui dev
```

Or run the UI standalone with an in-memory mock collector (no real agent, collector binary, or live traffic data required):

```bash
pnpm dev:ui
# or: make dev-ui
```

Optional flags (pass after `--` with `pnpm dev:ui`, e.g. `pnpm dev:ui -- --port 3100 --scenario offline`):

- `--port <port>`: UI dev server port (default `5173`)
- `--host <addr>`: bind address (default `127.0.0.1`)
- `--scenario <live|offline|hfo>`: mock gateway state (default `live`)
- `--require-login`: disable auto-login so `/login` is shown first (any credentials work)
- `--open`: open the browser automatically

Useful checks:

```bash
pnpm build
pnpm lint
pnpm typecheck
pnpm e2e
```
