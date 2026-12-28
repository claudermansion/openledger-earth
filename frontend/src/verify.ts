// Recomputes hashes and signatures in the browser, so that the passport does not
// have to trust the node. Mirrors `digest` in ledger-kernel/src/event.rs; the
// tests hold vectors produced by the Rust code.

export interface LedgerEvent {
  batch_id: string;
  step_index: number;
  step_name: string;
  location: string;
  previous_hash: string;
  event_hash: string;
  timestamp_utc: number;
  co2_emissions_kg: number;
  true_cost_cents: number;
  sensor_source: string;
  mass_kg?: number;
  distance_km?: number;
  energy_kwh?: number;
  commitments?: Record<string, string>;
  issuer_pubkey: string;
  signature: string;
}

export interface Batch {
  id: string;
  product_name: string;
  industry: string;
  market_price_cents: number;
  status: { state: 'Verified' } | { state: 'Halted'; reason: string };
  events: LedgerEvent[];
  total_co2_kg: number;
  total_true_cost_cents: number;
}

/** The public key of the demo data. Anyone can sign with it. */
export const DEMO_PUBKEY = '6cf682bc47be33f052dd5eb742f8d87483189646e20fa4f6c08d42f7af4da51a';

const GENESIS_HASH = '0'.repeat(64);
const utf8 = new TextEncoder();

function integer(value: number, size: 4 | 8): Uint8Array {
  // Larger numbers lose precision in JSON and could not be checked honestly.
  if (!Number.isSafeInteger(value) || value < 0) throw new Error('Zahl nicht exakt darstellbar');
  const bytes = new Uint8Array(size);
  let rest = BigInt(value);
  for (let index = size - 1; index >= 0; index -= 1) {
    bytes[index] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  return bytes;
}

/** Rust orders map keys by their UTF-8 bytes. */
function byBytes(a: string, b: string): number {
  const [x, y] = [utf8.encode(a), utf8.encode(b)];
  for (let index = 0; index < Math.min(x.length, y.length); index += 1) {
    if (x[index] !== y[index]) return x[index] - y[index];
  }
  return x.length - y.length;
}

async function digest(event: LedgerEvent): Promise<Uint8Array<ArrayBuffer>> {
  const fields: (string | Uint8Array)[] = [
    'openledger-earth/event/v1',
    event.batch_id,
    integer(event.step_index, 4),
    event.step_name,
    event.location,
    event.previous_hash,
    integer(event.timestamp_utc, 8),
    integer(event.co2_emissions_kg, 8),
    integer(event.true_cost_cents, 8),
    event.sensor_source,
    event.issuer_pubkey,
  ];
  for (const name of ['mass_kg', 'distance_km', 'energy_kwh'] as const) {
    const value = event[name];
    if (value !== undefined) fields.push(name, integer(value, 8));
  }
  const commitments = event.commitments ?? {};
  for (const name of Object.keys(commitments).sort(byBytes)) {
    fields.push('commitment', name, commitments[name]);
  }
  const parts = fields.flatMap((field) => {
    const bytes = typeof field === 'string' ? utf8.encode(field) : field;
    return [integer(bytes.length, 8), bytes];
  });
  const input = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    input.set(part, offset);
    offset += part.length;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', input));
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex: string, length: number): Uint8Array<ArrayBuffer> {
  if (hex.length !== length * 2 || !/^[0-9a-f]*$/i.test(hex)) throw new Error('Ungültiges Hex');
  return Uint8Array.from({ length }, (_, i) => Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16));
}

/** Throws if this browser cannot check at all: no WebCrypto (plain http outside localhost) or no Ed25519. */
export async function assertCanVerify(): Promise<void> {
  await crypto.subtle.importKey('raw', fromHex(DEMO_PUBKEY, 32), 'Ed25519', false, ['verify']);
}

/** Returns what is wrong with the chain of `batch`; empty if nothing is. */
export async function verifyChain(batch: Batch): Promise<string[]> {
  const problems: string[] = [];
  let previous = GENESIS_HASH;
  let co2 = 0;
  let cost = 0;
  for (const [index, event] of batch.events.entries()) {
    const fail = (text: string) => problems.push(`Schritt ${index + 1}: ${text}`);
    if (event.batch_id !== batch.id || event.step_index !== index) fail('gehört nicht an diese Stelle');
    if (event.previous_hash !== previous) fail('Verkettung unterbrochen');
    try {
      const hash = await digest(event);
      if (toHex(hash) !== event.event_hash) fail('Inhalt passt nicht zum Hash');
      const key = await crypto.subtle.importKey('raw', fromHex(event.issuer_pubkey, 32), 'Ed25519', false, ['verify']);
      const signed = await crypto.subtle.verify('Ed25519', key, fromHex(event.signature, 64), hash);
      if (!signed) fail('Signatur ungültig');
    } catch (error) {
      // Malformed data from the node is a failed check, not a weak browser.
      fail(`nicht prüfbar (${String(error)})`);
    }
    previous = event.event_hash;
    co2 += event.co2_emissions_kg;
    cost += event.true_cost_cents;
  }
  if (co2 !== batch.total_co2_kg || cost !== batch.total_true_cost_cents) {
    problems.push('Summen passen nicht zu den Schritten');
  }
  return problems;
}

/** What a QR code pins down: the chain as it was when the label was made. */
export interface Anchor {
  steps: number;
  head: string;
}

export function passportLink(base: string, batch: Batch): string {
  const head = batch.events.at(-1)?.event_hash ?? GENESIS_HASH;
  return `${base}#/pass/${encodeURIComponent(batch.id)}?steps=${batch.events.length}&head=${head}`;
}

export function parseRoute(hash: string): { id: string; anchor?: Anchor } | undefined {
  const match = /^#\/pass\/([^?]+)(?:\?(.*))?$/.exec(hash);
  if (!match) return undefined;
  let id: string;
  try {
    id = decodeURIComponent(match[1]);
  } catch {
    // A mistyped or truncated link shows the list instead of a blank page.
    return undefined;
  }
  const query = new URLSearchParams(match[2]);
  const head = query.get('head');
  const steps = Number(query.get('steps'));
  return head && Number.isInteger(steps) ? { id, anchor: { steps, head } } : { id };
}

/** Whether the chain still contains the state named on the label. */
export function matchesAnchor(batch: Batch, { steps, head }: Anchor): boolean {
  return steps > 0 && batch.events[steps - 1]?.event_hash === head;
}
