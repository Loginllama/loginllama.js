/**
 * The browser half of a login check. Import from `loginllama/browser` in
 * client code. It needs no API key and sends nothing anywhere: it returns a
 * string for your own sign-in request to carry to your server, which passes
 * it on to LoginLlama.
 */
import { Thumbmark } from "@thumbmarkjs/thumbmarkjs";

/** Send `collectClientContext()`'s value in this header, or a form field. */
export const CLIENT_CONTEXT_HEADER = "X-LoginLlama-Client";

export interface CollectOptions {
  /** A device id you already have. Skips the fingerprint. */
  deviceId?: string;
}

/**
 * A device id and the browser's time zone, as a JSON string.
 *
 * The device id is a ThumbmarkJS fingerprint (MIT). Its logging is turned
 * off, so the library makes no network request of its own.
 *
 * Resolves even when the fingerprint fails, with whatever it did collect: a
 * missing device id only weakens the check, and a sign-in form must never
 * wait on it.
 */
export async function collectClientContext(
  options: CollectOptions = {},
): Promise<string> {
  const context: { device_id?: string; timezone?: string } = {};

  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (timezone) context.timezone = timezone;

  if (options.deviceId) {
    context.device_id = options.deviceId;
  } else {
    try {
      const result = await new Thumbmark({
        logging: false,
        collect_beacon: false,
      }).get();
      context.device_id = result.thumbmark;
    } catch (error) {
      console.warn("LoginLlama: no device id for this sign-in", error);
    }
  }

  return JSON.stringify(context);
}
