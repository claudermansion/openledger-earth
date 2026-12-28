import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { type Batch, type LedgerEvent, matchesAnchor, parseRoute, passportLink, verifyChain } from './verify.ts';

// Both files are output of the Rust code: a demo batch as served by the API and
// an event with every optional field, signed by the CLI.
const load = (name: string) => JSON.parse(readFileSync(new URL(`testdata/${name}`, import.meta.url), 'utf8'));
const batch = (): Batch => load('batch.json');

test('a chain from the Rust node verifies', async () => {
  assert.deepEqual(await verifyChain(batch()), []);
});

test('optional fields and commitments are hashed like in Rust', async () => {
  const event: LedgerEvent = load('full-event.json');
  event.step_index = 4;
  const single = { ...batch(), events: [event], total_co2_kg: 5, total_true_cost_cents: 500 };
  const problems = await verifyChain(single);
  // Its place in the chain is wrong on purpose, content and signature are not.
  assert.deepEqual(problems, ['Schritt 1: gehört nicht an diese Stelle']);
});

test('a changed value, signature or total is reported', async () => {
  const changed = batch();
  changed.events[1].co2_emissions_kg -= 1;
  changed.total_co2_kg -= 1;
  assert.deepEqual(await verifyChain(changed), ['Schritt 2: Inhalt passt nicht zum Hash', 'Schritt 2: Signatur ungültig']);

  const forged = batch();
  forged.events[0].signature = forged.events[1].signature;
  assert.deepEqual(await verifyChain(forged), ['Schritt 1: Signatur ungültig']);

  const totals = batch();
  totals.total_co2_kg = 1;
  assert.deepEqual(await verifyChain(totals), ['Summen passen nicht zu den Schritten']);
});

test('malformed data is a failed check, not an exception', async () => {
  const forged = batch();
  forged.events[0].signature = 'zz';
  const problems = await verifyChain(forged);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /^Schritt 1: nicht prüfbar/);
});

test('a broken link is no route instead of an exception', () => {
  assert.equal(parseRoute('#/pass/%E0%A4%A'), undefined);
});

test('the QR link round-trips and detects a shortened chain', () => {
  const full = batch();
  const link = passportLink('http://host/', full);
  const route = parseRoute(link.slice(link.indexOf('#')));
  assert.equal(route?.id, full.id);
  assert.ok(route?.anchor);
  assert.ok(matchesAnchor(full, route.anchor));
  assert.ok(!matchesAnchor({ ...full, events: full.events.slice(0, 3) }, route.anchor));
});
