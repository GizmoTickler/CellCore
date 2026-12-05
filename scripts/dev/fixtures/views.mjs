/**
 * One fixture per GET endpoint the section views read (everything the Status page and the shell
 * do not already get from core.mjs). Keys are paths, or "METHOD path" for a write that needs a
 * particular answer. A value is the JSON body or a function `(ctx) => body`, where ctx is
 * `{ scenario, version, url, now, body }`. Return `{ __status: 409, error: "..." }` for an error.
 *
 * When a view shows "No fixture for ..." or stays empty, open /__mock/log on the mock server:
 * it lists every GET that fell through. Add the entry here, next to its section.
 */
export const viewRoutes = {};
