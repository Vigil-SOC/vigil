import { useEffect, useState } from 'react'
import { autonomyApi, type Emulation } from '../../services/api'
import { errorText } from '../../shared/errorText'
import { Icon } from '../../shared/icons'
import { ConfirmDialog, NumberInput, Select, TextInput, Toggle } from '../../shared/ui'
import type { SectionProps } from './types'
import type { useEmulation } from './useSettings'

// As core/response/emulation.py: one hostname, nothing a runner could read as a flag
const validHost = (h: string) => h.length > 0 && h.length <= 253 && !h.startsWith('-') && !/\s/.test(h)
// As workload_name there: <namespace>/<name>, both halves non-empty, neither starting “-”
const WORKLOAD = /^workload:/i
const isWorkload = (t: string) => WORKLOAD.test(t)
const workloadOk = (t: string) => {
  const [ns, name, ...rest] = t.replace(WORKLOAD, '').split('/')
  return !rest.length && !!ns && !!name && !ns.startsWith('-') && !name.startsWith('-')
}
// As as_target there: a bare <namespace>/<name>, its namespace a DNS-1123 label, is listed as its workload: key
const NAMESPACE = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/i
const asTarget = (t: string) =>
  !isWorkload(t) && !/^agent:/i.test(t) && workloadOk(t) && NAMESPACE.test(t.split('/')[0]) ? `workload:${t}` : t
// As valid_target there: an agent: or workload: Entity Key, or one hostname that is not a URL (an IP address included)
const targetError = (t: string) => {
  if (!validHost(t)) return 'One hostname, agent: or workload: key, with no spaces and no leading “-”.'
  if (isWorkload(t)) return workloadOk(t) ? '' : 'Name the workload as workload:<namespace>/<name>.'
  if (/^agent:/i.test(t)) return t.length > 6 ? '' : 'Name the agent after “agent:”.'
  if (t.includes('://') || t.includes('/') || t.includes('@')) return 'A hostname, not a URL: list the host the URL is on.'
  if (t.includes(':') && !isIPv6(t)) return 'A hostname without a port.'
  return ''
}
const STOPPED_LOOSEN = 'Stopped: resume first'
// The autonomy ceiling's card, which a blocked scheduled run points to
export const CEILING_CARD_ID = 'lim-ceiling'
// As SCHEDULE_BOUNDS in core/response/emulation.py
const DAYS = { min: 1, max: 30 }
const TECHNIQUES = { min: 1, max: 10 }
type ScheduleBody = { on?: boolean; every_days?: number; techniques?: number }

// As core/detections/reconstruction.normal_address: one IPv4 or IPv6 address, said why not when it isn't
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const isIPv6 = (v: string) => {
  if (!v.includes(':') || /[[\]/%]/.test(v)) return false
  try {
    return new URL(`http://[${v}]/`).hostname.length > 2
  } catch {
    return false
  }
}
const addressError = (v: string) =>
  IPV4.test(v) || isIPv6(v)
    ? ''
    : v.includes('/')
      ? 'One address, not a network: list each address on its own.'
      : /^(\[.+\]|[\d.]+):\d+$/.test(v)
        ? 'One address, without a port.'
        : 'Not an IPv4 or IPv6 address. A hostname goes in the host list above.'

/** Settings › Limits & autonomy: the hosts emulators may run on. A tool is an emulator by its binding, set on
 * its classify row. Adding a host needs ai_autonomy.write and asks first; removing needs ai_autonomy.stop.
 * A host's addresses only widen what its steps join to, never where emulators run: ai_autonomy.write, no ask. */
export default function EmulatorsBlock({
  emulation,
  stopped,
  canRaise,
  canLower,
  notify,
}: {
  emulation: ReturnType<typeof useEmulation>
  stopped: boolean
  canRaise: boolean
  canLower: boolean
  notify: SectionProps['notify']
}) {
  const { data, failed, save } = emulation
  const [host, setHost] = useState('')
  const [pending, setPending] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const run = (body: Parameters<typeof save>[0], ok: string) => {
    setBusy(true)
    save(body)
      .then(() => notify('ok', ok))
      .catch((err) => notify('err', errorText(err, 'The emulators were not saved.')))
      .finally(() => {
        setBusy(false)
        setPending(null)
      })
  }
  const confirm = () => {
    if (!data || !pending) return
    run({ hosts: [...data.hosts, pending] }, 'Host listed. Emulators may run on it now.')
    setHost('')
  }
  const typed = host.trim()
  const known = data?.hosts.some((h) => h.toLowerCase() === typed.toLowerCase())
  const hostError =
    typed && !validHost(typed) ? 'One hostname, with no spaces and no leading “-”.' : known ? 'Already listed.' : ''
  const addHost = () => typed && !hostError && setPending(typed)
  const mayAdd = canRaise && !stopped

  return (
    <div className="lim-tools mt-3">
      <div className="lim-tools-head">
        <h4>Emulators</h4>
        <span>
          Emulators run only on the hosts listed here; any other host is refused before the call leaves, and an empty
          list refuses every emulation. Some techniques change a host in ways that cannot be undone. A tool becomes an
          emulator when its row under Outside tools is bound to Emulator.
        </span>
        {!canLower && <span>Your role can see these but not change them.</span>}
        {canLower && !canRaise && <span>Your role can remove a host. Adding one needs permission to loosen autonomy.</span>}
        {stopped && canRaise && (
          <span className="lim-class-note">
            <Icon name="alert" size={13} /> {STOPPED_LOOSEN}
          </span>
        )}
      </div>
      {failed && !data && <span className="text-xs text-tx-3">Could not load the emulators. Reload to try again.</span>}
      {data && (
        <>
          <div className="lim-row lim-emu-hosts lim-emu-wide">
            <span className="lim-row-title">
              Hosts emulators may run on
              <span>A hostname matches a listed one exactly, ignoring case. Vigil sends the list with each call.</span>
            </span>
            <span className={`lim-row-tag${data.hosts.length ? '' : ' fair'}`}>
              {data.hosts.length
                ? `${data.hosts.length} ${data.hosts.length === 1 ? 'host' : 'hosts'}`
                : 'None listed: every emulation is refused'}
            </span>
            <span className="lim-row-ctl lim-emu-add">
              {canRaise && (
                <>
                  <TextInput
                    aria-label="Host to list"
                    placeholder="lab-win10-01"
                    value={host}
                    disabled={!mayAdd || busy}
                    title={stopped ? STOPPED_LOOSEN : undefined}
                    onChange={(e) => setHost(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && addHost()}
                  />
                  <button
                    type="button"
                    className="btn"
                    disabled={!mayAdd || busy || !typed || !!hostError}
                    onClick={addHost}
                  >
                    Add
                  </button>
                </>
              )}
            </span>
            {hostError && <span className="lim-emu-err">{hostError}</span>}
            {data.hosts.length > 0 && (
              <span className="lim-emu-chips">
                {data.hosts.map((h) => (
                  <span className="chip" key={h}>
                    <span className="lim-tool-name">{h}</span>
                    {canLower && (
                      <button
                        type="button"
                        className="lim-emu-x"
                        aria-label={`Remove ${h}`}
                        disabled={busy}
                        onClick={() => run({ hosts: data.hosts.filter((x) => x !== h) }, `${h} removed.`)}
                      >
                        <Icon name="close" size={11} />
                      </button>
                    )}
                  </span>
                ))}
              </span>
            )}
          </div>
          {data.hosts.map((h) => (
            <HostAddresses
              key={h}
              host={h}
              listed={data.addresses[h] ?? []}
              canEdit={canRaise}
              busy={busy}
              save={(next, ok) => run({ addresses: { ...data.addresses, [h]: next } }, ok)}
            />
          ))}
          <TestTargets
            data={data}
            stopped={stopped}
            canRaise={canRaise}
            canLower={canLower}
            busy={busy}
            save={run}
            notify={notify}
          />
          <Schedule data={data} stopped={stopped} canRaise={canRaise} canLower={canLower} busy={busy} save={run} />
        </>
      )}
      <ConfirmDialog
        open={pending != null}
        title={`Let emulators run on ${pending ?? ''}?`}
        body="Every emulator may then run techniques on this host, and some change a host in ways that cannot be undone. Your name goes on the audit trail."
        confirmLabel="List host"
        busy={busy}
        onConfirm={confirm}
        onClose={() => !busy && setPending(null)}
      />
    </div>
  )
}

/** The targets a tool bound to weakness_test may test (#7380), a consent apart from the hosts: adding one needs
 * ai_autonomy.write and asks first, refused while stopped; removing needs ai_autonomy.stop. Test on a target
 * (#7382) starts a threat hunt as the person; the API's refusal is shown as it gives it. */
function TestTargets({
  data,
  stopped,
  canRaise,
  canLower,
  busy,
  save,
  notify,
}: {
  data: Emulation
  stopped: boolean
  canRaise: boolean
  canLower: boolean
  busy: boolean
  save: (body: { test_targets: string[] }, ok: string) => void
  notify: SectionProps['notify']
}) {
  const [value, setValue] = useState('')
  const [pending, setPending] = useState<string | null>(null)
  const [testing, setTesting] = useState<string | null>(null)
  const [tool, setTool] = useState('')
  const [starting, setStarting] = useState(false)
  const tools = data.test_tools
  // A tool is named only when more than one is bound; with none, the API says why
  const pick = tools.length > 1
  const openTest = (t: string) => {
    setTool('')
    setTesting(t)
  }
  const startTest = () => {
    if (!testing) return
    setStarting(true)
    autonomyApi
      .testTarget({ target: testing, ...(pick ? { tool } : {}) })
      .then(({ data: r }) =>
        notify('ok', `Test of ${r.target} with ${r.tool} queued: a threat hunt starts on it shortly.`),
      )
      .catch((err) => notify('err', errorText(err, `The test of ${testing} did not start.`)))
      .finally(() => {
        setStarting(false)
        setTesting(null)
      })
  }
  const listed = data.test_targets
  const typed = asTarget(value.trim())
  const error = !typed
    ? ''
    : targetError(typed) || (listed.some((t) => t.toLowerCase() === typed.toLowerCase()) ? 'Already listed.' : '')
  const add = () => typed && !error && setPending(typed)
  const mayAdd = canRaise && !stopped
  return (
    <div className="lim-row lim-emu-hosts lim-emu-wide">
      <span className="lim-row-title">
        Test targets
        <span>
          The applications and AI agents a tool bound to Weakness test may test: a hostname, or an agent: key. A call
          on any other target is refused before it leaves; a URL passes when its host is listed. A
          workload:&lt;namespace&gt;/&lt;name&gt; key lists a Kubernetes workload an emulator may run a step in instead.
        </span>
      </span>
      <span className={`lim-row-tag${listed.length ? '' : ' fair'}`}>
        {listed.length
          ? `${listed.length} ${listed.length === 1 ? 'target' : 'targets'}`
          : 'None listed: every weakness test is refused'}
      </span>
      <span className="lim-row-ctl lim-emu-add">
        {canRaise && (
          <>
            <TextInput
              aria-label="Test target to list"
              placeholder="shop.example.com"
              value={value}
              disabled={!mayAdd || busy}
              title={stopped ? STOPPED_LOOSEN : undefined}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && add()}
            />
            <button type="button" className="btn" disabled={!mayAdd || busy || !typed || !!error} onClick={add}>
              Add
            </button>
          </>
        )}
      </span>
      {error && <span className="lim-emu-err">{error}</span>}
      {listed.length > 0 && (
        <span className="lim-emu-chips">
          {listed.map((t) => (
            <span className="chip" key={t}>
              <span className="lim-tool-name">{t}</span>
              {/* No weakness test takes a workload: emulators run in it */}
              {!isWorkload(t) && (
                <button
                  type="button"
                  className="lim-emu-test"
                  aria-label={`Test ${t}`}
                  disabled={busy || starting}
                  onClick={() => openTest(t)}
                >
                  Test
                </button>
              )}
              {canLower && (
                <button
                  type="button"
                  className="lim-emu-x"
                  aria-label={`Remove test target ${t}`}
                  disabled={busy}
                  onClick={() => save({ test_targets: listed.filter((x) => x !== t) }, `${t} removed from test targets.`)}
                >
                  <Icon name="close" size={11} />
                </button>
              )}
            </span>
          ))}
        </span>
      )}
      <ConfirmDialog
        open={pending != null}
        title={pending && isWorkload(pending) ? `Let emulators run in ${pending}?` : `Let weakness tests test ${pending ?? ''}?`}
        body={
          pending && isWorkload(pending)
            ? 'Every tool bound as an emulator that can enter a workload may then run attack steps inside it. Your name goes on the audit trail.'
            : 'Every tool bound to Weakness test may then attack this target to prove what is weak in it. Your name goes on the audit trail.'
        }
        confirmLabel="List target"
        busy={busy}
        onConfirm={() => {
          if (!pending) return
          save(
            { test_targets: [...listed, pending] },
            `${pending} listed. ${isWorkload(pending) ? 'Emulators may run in it now.' : 'Weakness tests may test it now.'}`,
          )
          setPending(null)
          setValue('')
        }}
        onClose={() => !busy && setPending(null)}
      />
      <ConfirmDialog
        open={testing != null}
        title={`Test ${testing ?? ''}?`}
        danger={false}
        body={
          <>
            <p>
              A threat hunt asks {pick ? 'the tool you choose' : (tools[0] ?? 'the bound tool')} to test this target,
              searches retention for the steps of each weakness it proves, and can propose a block that ends in 14 days
              and a fix. Each waits in Approvals unless the autonomy ceiling lets it through.
            </p>
            {pick && (
              <div className="mt-3">
                <Select
                  label="Tool to test with"
                  placeholder="Choose a tool"
                  value={tool}
                  options={tools.map((x) => ({ value: x, label: x }))}
                  onSelect={setTool}
                />
              </div>
            )}
          </>
        }
        confirmLabel="Start test"
        busy={starting}
        confirmDisabled={pick && !tool}
        onConfirm={startTest}
        onClose={() => !starting && setTesting(null)}
      />
    </div>
  )
}

/** One listed host's addresses: a Finding naming one, as source or destination, joins that host's steps. */
function HostAddresses({
  host,
  listed,
  canEdit,
  busy,
  save,
}: {
  host: string
  listed: string[]
  canEdit: boolean
  busy: boolean
  save: (next: string[], ok: string) => void
}) {
  const [value, setValue] = useState('')
  const typed = value.trim()
  const error = !typed
    ? ''
    : addressError(typed) || (listed.some((a) => a.toLowerCase() === typed.toLowerCase()) ? 'Already listed.' : '')
  const add = () => {
    if (!typed || error) return
    save([...listed, typed], `${typed} listed for ${host}.`)
    setValue('')
  }
  return (
    <div className="lim-row lim-emu-wide lim-emu-addr">
      <span className="lim-row-title">
        <span className="lim-tool-name">{host}</span>
        <span>Addresses Findings may name this host by, on either side of a flow.</span>
      </span>
      <span className={`lim-row-tag${listed.length ? '' : ' fair'}`}>
        {listed.length
          ? `${listed.length} ${listed.length === 1 ? 'address' : 'addresses'}`
          : 'None: Findings naming it only by address cannot join its steps'}
      </span>
      <span className="lim-row-ctl lim-emu-add">
        {canEdit && (
          <>
            <TextInput
              aria-label={`Address for ${host}`}
              placeholder="10.0.0.5"
              value={value}
              disabled={busy}
              onChange={(e) => setValue(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && add()}
            />
            <button type="button" className="btn" disabled={busy || !typed || !!error} onClick={add}>
              Add
            </button>
          </>
        )}
      </span>
      {error && <span className="lim-emu-err">{error}</span>}
      {listed.length > 0 && (
        <span className="lim-emu-chips">
          {listed.map((a) => (
            <span className="chip" key={a}>
              <span className="lim-tool-name">{a}</span>
              {canEdit && (
                <button
                  type="button"
                  className="lim-emu-x"
                  aria-label={`Remove ${a} from ${host}`}
                  disabled={busy}
                  onClick={() =>
                    save(
                      listed.filter((x) => x !== a),
                      `${a} removed from ${host}.`,
                    )
                  }
                >
                  <Icon name="close" size={11} />
                </button>
              )}
            </span>
          ))}
        </span>
      )}
    </div>
  )
}

const scheduleText = (d: Emulation) =>
  d.on
    ? `On: every ${d.every_days} ${d.every_days === 1 ? 'day' : 'days'}, ${d.techniques} ${d.techniques === 1 ? 'technique' : 'techniques'}`
    : 'Off'

/** The scheduled emulation (#6771): on, how often, how many techniques. On, a shorter interval or more techniques
 * loosens (ai_autonomy.write, refused while stopped); the reverse tightens (ai_autonomy.stop). Only changed fields go. */
function Schedule({
  data,
  stopped,
  canRaise,
  canLower,
  busy,
  save,
}: {
  data: Emulation
  stopped: boolean
  canRaise: boolean
  canLower: boolean
  busy: boolean
  save: (body: ScheduleBody, ok: string) => void
}) {
  const [days, setDays] = useState(String(data.every_days))
  const [count, setCount] = useState(String(data.techniques))
  // A stored change resets the fields; a re-read that changes neither keeps what was typed.
  useEffect(() => setDays(String(data.every_days)), [data.every_days])
  useEffect(() => setCount(String(data.techniques)), [data.techniques])
  const loosenRefusal = !canRaise
    ? 'Your role can turn this off, lengthen the interval or lower the count. The reverse needs permission to loosen autonomy.'
    : stopped
      ? STOPPED_LOOSEN
      : null
  const parse = (v: string, b: { min: number; max: number }) => {
    const n = Number(v)
    return v.trim() !== '' && Number.isInteger(n) && n >= b.min && n <= b.max ? n : null
  }
  const nDays = parse(days, DAYS)
  const nCount = parse(count, TECHNIQUES)
  const body: ScheduleBody = {}
  if (nDays != null && nDays !== data.every_days) body.every_days = nDays
  if (nCount != null && nCount !== data.techniques) body.techniques = nCount
  const loosens = (body.every_days ?? data.every_days) < data.every_days || (body.techniques ?? data.techniques) > data.techniques
  const invalid = nDays == null || nCount == null
  const changed = Object.keys(body).length > 0
  const why = invalid
    ? `Enter whole numbers: ${DAYS.min}–${DAYS.max} days and ${TECHNIQUES.min}–${TECHNIQUES.max} techniques.`
    : changed && loosens
      ? loosenRefusal
      : null
  const commit = () => changed && !why && save(body, 'Schedule saved.')
  const toggle = (on: boolean) =>
    save({ on }, on ? 'Scheduled emulation is on.' : 'Scheduled emulation is off. No run starts on its own.')
  const mayEdit = canLower
  return (
    <>
      <div className="lim-row lim-emu-wide">
        <span className="lim-row-title">
          Scheduled emulation
          <span>
            Every interval, Vigil runs the detection-gaps workflow on the listed hosts with up to this many techniques,
            those whose Caught proof is oldest first, as a run no person started.
          </span>
        </span>
        <span className="lim-row-tag">{scheduleText(data)}</span>
        <span className="lim-row-ctl">
          {canRaise ? (
            <Toggle
              label="Scheduled emulation"
              checked={data.on}
              disabled={busy || (!data.on && stopped)}
              title={!data.on && stopped ? STOPPED_LOOSEN : undefined}
              onChange={toggle}
            />
          ) : canLower && data.on ? (
            <Toggle label="Scheduled emulation" checked onChange={() => toggle(false)} disabled={busy} />
          ) : (
            <span className="text-sm text-tx-2">{data.on ? 'On' : 'Off'}</span>
          )}
        </span>
        {data.blocked && (
          <span className="lim-class-note lim-emu-blocked">
            <Icon name="alert" size={13} className="shrink-0" />
            <span>
              {data.on ? 'Scheduled runs are not starting: ' : 'Turned on, a run would not start: '}
              {data.blocked}.{' '}
              <button
                type="button"
                className="stop-link"
                onClick={() => document.getElementById(CEILING_CARD_ID)?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
              >
                Autonomy ceiling
              </button>
            </span>
          </span>
        )}
      </div>
      <div className="lim-row lim-emu-wide lim-emu-addr">
        <span className="lim-row-title">
          How often, and how much
          <span>
            Every {DAYS.min}–{DAYS.max} days; {TECHNIQUES.min}–{TECHNIQUES.max} techniques a run, since one run has 24
            turns.
          </span>
        </span>
        <span className="lim-row-tag">
          Defaults: every {data.defaults.every_days} days, {data.defaults.techniques} techniques
        </span>
        <span className="lim-row-ctl lim-emu-sched">
          {mayEdit ? (
            <>
              <NumberInput
                id="lim-emu-days"
                aria-label="Days between runs"
                style={{ width: 56 }}
                min={DAYS.min}
                max={DAYS.max}
                step={1}
                value={days}
                disabled={busy}
                onChange={(e) => setDays(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && commit()}
              />
              <label htmlFor="lim-emu-days">days,</label>
              <NumberInput
                id="lim-emu-techniques"
                aria-label="Techniques per run"
                style={{ width: 56 }}
                min={TECHNIQUES.min}
                max={TECHNIQUES.max}
                step={1}
                value={count}
                disabled={busy}
                onChange={(e) => setCount(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && commit()}
              />
              <label htmlFor="lim-emu-techniques">techniques</label>
              <button type="button" className="btn" disabled={busy || !changed || !!why} onClick={commit}>
                Save
              </button>
            </>
          ) : (
            <span className="text-sm text-tx-2">
              Every {data.every_days} days, {data.techniques} techniques
            </span>
          )}
        </span>
        {mayEdit && why && (changed || invalid) && <span className="lim-emu-err">{why}</span>}
      </div>
    </>
  )
}
