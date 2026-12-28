import qrcode from 'qrcode-generator';
import { useEffect, useState, useSyncExternalStore } from 'react';
import { type Anchor, type Batch, DEMO_PUBKEY, assertCanVerify, matchesAnchor, parseRoute, passportLink, verifyChain } from './verify.ts';

const euro = (cents: number) => (cents / 100).toLocaleString('de-AT', { style: 'currency', currency: 'EUR' });
const date = (seconds: number) => new Date(seconds * 1000).toLocaleDateString('de-AT');

function useHash(): string {
  return useSyncExternalStore(
    (changed) => {
      window.addEventListener('hashchange', changed);
      return () => window.removeEventListener('hashchange', changed);
    },
    () => window.location.hash,
  );
}

/** Loads `url` now and every five seconds, so that a halt shows up by itself. */
function useLive<T>(url: string): { data?: T; error?: string } {
  const [state, setState] = useState<{ url: string; data?: T; error?: string }>({ url });
  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout>;
    // The next load starts after this one, so an older answer never wins.
    const load = async () => {
      try {
        const response = await fetch(url, { signal: AbortSignal.timeout(10_000) });
        if (!response.ok) throw new Error(response.status === 404 ? 'Charge nicht gefunden' : `HTTP ${response.status}`);
        const data = (await response.json()) as T;
        // Unchanged data keeps its identity, so it is not checked again.
        if (active)
          setState((old) =>
            old.url === url && JSON.stringify(old.data) === JSON.stringify(data)
              ? { url, data: old.data }
              : { url, data },
          );
      } catch (error) {
        // The last data stays visible, marked as outdated by the error.
        if (active) setState((old) => ({ url, data: old.url === url ? old.data : undefined, error: String(error) }));
      }
      if (active) timer = setTimeout(load, 5000);
    };
    void load();
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [url]);
  return state.url === url ? state : {};
}

type Check = { state: 'pending' | 'ok' } | { state: 'bad' | 'unavailable'; problems: string[] };

function useCheck(batch: Batch): Check {
  // The result is stored with its batch: newer data is never shown as checked.
  const [checked, setChecked] = useState<{ batch: Batch; check: Check }>();
  useEffect(() => {
    let active = true;
    const done = (check: Check) => active && setChecked({ batch, check });
    assertCanVerify().then(
      () =>
        verifyChain(batch).then(
          (problems) => done(problems.length ? { state: 'bad', problems } : { state: 'ok' }),
          (error: unknown) => done({ state: 'bad', problems: [String(error)] }),
        ),
      (error: unknown) => done({ state: 'unavailable', problems: [String(error)] }),
    );
    return () => {
      active = false;
    };
  }, [batch]);
  return checked?.batch === batch ? checked.check : { state: 'pending' };
}

function QrCode({ batch }: { batch: Batch }) {
  const base = import.meta.env.VITE_PUBLIC_URL ?? `${window.location.origin}${window.location.pathname}`;
  const link = passportLink(base, batch);
  const code = qrcode(0, 'M');
  code.addData(link);
  code.make();
  const image = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(code.createSvgTag({ cellSize: 4, margin: 16, scalable: true }))}`;
  return (
    <figure className="qr">
      <img src={image} alt={`QR-Code zum Produktpass ${batch.id}`} width={220} height={220} />
      <figcaption>
        Enthält den Stand nach {batch.events.length} Schritten.{' '}
        <a href={image} download={`${batch.id}.svg`}>
          Als SVG speichern
        </a>
      </figcaption>
    </figure>
  );
}

function Passport({ batch, anchor }: { batch: Batch; anchor?: Anchor }) {
  const check = useCheck(batch);
  const demo = batch.events.some((event) => event.issuer_pubkey === DEMO_PUBKEY);
  return (
    <>
      <h1>{batch.product_name}</h1>
      <p className="muted">
        {batch.id} · {batch.industry}
      </p>

      {batch.status.state === 'Halted' && <p className="note bad">Charge angehalten: {batch.status.reason}</p>}
      {check.state === 'pending' && <p className="note">Kette wird geprüft …</p>}
      {check.state === 'ok' && (
        <p className="note ok">Hashes, Verkettung und Signaturen wurden in deinem Browser nachgerechnet.</p>
      )}
      {check.state === 'bad' && <p className="note bad">Prüfung fehlgeschlagen: {check.problems.join('; ')}</p>}
      {check.state === 'unavailable' && (
        <p className="note warn">Dieser Browser kann hier nicht prüfen (HTTPS oder localhost nötig): {check.problems[0]}</p>
      )}
      {anchor && !matchesAnchor(batch, anchor) && (
        <p className="note bad">Der QR-Code passt nicht zur Kette. Die Historie wurde ersetzt oder gekürzt.</p>
      )}
      {/* The node only claims the hashes: confirm the label after they were recomputed. */}
      {anchor && matchesAnchor(batch, anchor) && check.state === 'ok' && (
        <p className="note ok">Der QR-Code passt zur Kette (Stand nach {anchor.steps} Schritten).</p>
      )}
      {demo && (
        <p className="note warn">Demo-Daten: signiert mit einem öffentlichen Schlüssel, also kein Herkunftsnachweis.</p>
      )}

      <dl className="totals">
        <div>
          <dt>CO₂</dt>
          <dd>{batch.total_co2_kg.toLocaleString('de-AT')} kg</dd>
        </div>
        <div>
          <dt>True Cost</dt>
          <dd>{euro(batch.total_true_cost_cents)}</dd>
        </div>
        <div>
          <dt>Marktpreis</dt>
          <dd>{euro(batch.market_price_cents)}</dd>
        </div>
      </dl>

      <ol>
        {batch.events.map((event) => (
          <li key={event.event_hash}>
            <strong>{event.step_name}</strong>
            <span>
              {event.location} · {date(event.timestamp_utc)}
            </span>
            <span>
              {event.co2_emissions_kg.toLocaleString('de-AT')} kg CO₂ · {euro(event.true_cost_cents)}
            </span>
            <details>
              <summary>Nachweis</summary>
              <code>Sensor {event.sensor_source}</code>
              <code>Hash {event.event_hash}</code>
              <code>Aussteller {event.issuer_pubkey}</code>
            </details>
          </li>
        ))}
      </ol>

      <QrCode batch={batch} />
      <p className="muted">
        Ob der Aussteller zugelassen ist und die Angaben stimmen, prüft dieser Browser nicht.
      </p>
    </>
  );
}

function PassportPage({ id, anchor }: { id: string; anchor?: Anchor }) {
  const { data, error } = useLive<Batch>(`/api/v1/batches/${encodeURIComponent(id)}`);
  return (
    <>
      <a href="#/">← Alle Chargen</a>
      {error && <p className="note warn">Nicht aktuell: {error}</p>}
      {data && <Passport batch={data} anchor={anchor} />}
    </>
  );
}

function BatchList() {
  const { data, error } = useLive<Batch[]>('/api/v1/batches');
  return (
    <>
      <h1>Produktpässe</h1>
      {error && <p className="note warn">Nicht aktuell: {error}</p>}
      <ul>
        {data?.map((batch) => (
          <li key={batch.id}>
            <a href={`#/pass/${encodeURIComponent(batch.id)}`}>{batch.product_name}</a>
            <span>
              {batch.id} · {batch.status.state === 'Halted' ? 'angehalten' : 'aktiv'}
            </span>
          </li>
        ))}
      </ul>
    </>
  );
}

export function App() {
  const route = parseRoute(useHash());
  return <main>{route ? <PassportPage key={route.id} {...route} /> : <BatchList />}</main>;
}
