# Agent notes

LoginLlama Node.js/TypeScript SDK, published to npm as `loginllama`. Node 24 or higher.
pnpm only (`pnpm-lock.yaml`, `packageManager: pnpm@9.15.0`). CI tests on Node 24 and 26.

## Commands

- Install: `pnpm install --frozen-lockfile`
- Test: `pnpm test`; one file: `pnpm exec jest src/__tests__/api.test.ts`
- Coverage (CI runs this, 75% line threshold): `pnpm run test:coverage`
- Lint: `pnpm run lint` (oxlint with `--deny-warnings`, then eslint)
- Format check: `pnpm run format:check` (prettier on `src`); fix with `pnpm exec prettier --write src`
- Build and typecheck: `pnpm run build` (`tsc` into `lib/`, git-ignored)

## Rules

- PR titles must be conventional commits (`feat:`, `fix:`, `chore:`, ...). CI validates them.
- release-please owns `version` in `package.json`, `CHANGELOG.md` and `.release-please-manifest.json`. Never edit them by hand.
- The `test` and `betterleaks` checks must pass. `test` runs lint, format check and coverage.
- Public API is semver. Do not change exports in `src/loginllama.ts`, `src/browser.ts` or the `exports` map in `package.json` without a `feat!:` or `fix!:` title.
- `POST` calls fail open in `src/api.ts`: network errors, timeouts and non-API failures return a result with `recommended_action: "allow"`. API error bodies (bad key, quota) are real answers and surface as `result.error`.
- The client authenticates with the `X-API-KEY` header against `https://loginllama.app/api/v1` (override with `LOGINLLAMA_API_BASE_URL` or the `baseUrl` option).
- Never log or send raw passwords. The SDK takes a user identifier, IP, User-Agent and session id only.
- Tests live in `src/__tests__/*.test.ts` and run through ts-jest.

## Layout

- `src/loginllama.ts`: `LoginLlama` client, `check()`, middleware
- `src/api.ts`: HTTP wrapper, timeout and fail-open handling
- `src/context-detector.ts`, `src/ip-extractor.ts`, `src/client-context.ts`: request context detection
- `src/browser.ts`: browser entry point (`loginllama/browser`)
- `src/types.ts`: public types
