import { decodeCalendarRead, decodeCalendarSourceView, type CalendarWorkspacePorts } from './sourceReads';

type Period = 'today' | 'tomorrow' | 'this week' | 'next week';

// Recognize a single calendar read. The only context carried forward is a
// date range from the user's own question, never an event or model reply.
const periods = /\b(today|tomorrow|this week|next week)\b/g;
const normalize = (text: string) => text.toLowerCase().replace(/’/g, "'")
  .replace(/[\s?.!]+$/, '').replace(/\s+/g, ' ').trim();

export function scheduleQuestion(text: string, previous = ''): Period | null {
  const words = normalize(text).replace(/^(?:please |(?:can|could|would) you (?:please )?)/, '')
    .replace(/,? please$/, '');
  if (/^(?:i (?:mean|meant) )?(?:show (?:me )?)?(?:(?:my|our|the) )?(?:family )?(?:calendar|schedule|agenda)$/.test(words)) {
    const prior = normalize(previous).match(periods);
    return prior?.length === 1 ? prior[0] as Period : 'today';
  }
  const hits = words.match(periods);
  if (hits?.length !== 1) return null;
  const period = hits[0] as Period;
  const ask = words.replace(periods, '@');
  if (/^(?:(?:and|for|how about|what about|show me|anything|now) )?@$/.test(ask)) {
    return previous && /\b(trello|todoist|tasks?|routines?|board|cards?)\b/.test(normalize(previous)) ? null : period;
  }
  const patterns = [
    /^(?:what (?:does|will)|how (?:does|will)) @ look(?: like)?(?: for (?:me|us))?$/,
    /^(?:what (?:does|will)|how (?:does|will)) (?:my |our |the )?(?:calendar|schedule|agenda) look(?: like)? (?:for |on )?@$/,
    /^(?:show (?:me )?|what(?:'s|s| is) )?@(?:'s)? (?:calendar|events|schedule|agenda|appointments)$/,
    /^what (?:events? |appointments? |meetings? |plans? )?(?:do (?:i|we) have|have (?:i|we) got)(?: (?:scheduled|planned|going on|on (?:my|our|the) (?:schedule|calendar)))? (?:for |on )?@$/,
    /^what(?:'s|s| is) (?:happening|going on|planned|scheduled|coming up)(?: for (?:me|us))? (?:for |on )?@$/,
    /^(?:what(?:'s|s| is) (?:on )?|(?:show|tell|give)(?: me)? |what about |how about )?(?:(?:my|our|the) )?(?:family )?(?:calendar|schedule|agenda|events|appointments|meetings|plans) (?:for |on )?@$/,
    /^(?:do (?:i|we) have|are there) (?:anything|plans|any (?:events|appointments|meetings))(?: scheduled)? (?:for |on )?@$/,
    /^(?:show me )?what(?:'s|s| is) on (?:my|our|the) (?:family )?(?:calendar|schedule|agenda) (?:for |on )?@$/,
  ];
  return patterns.some(pattern => pattern.test(ask)) ? period : null;
}

// The server's today is a calendar date in the source zone. Arithmetic on
// its UTC components keeps DST and the device clock out of the selection.
function offset(date: string, days: number) {
  const value = new Date(date + 'T00:00:00Z');
  value.setUTCDate(value.getUTCDate() + days);
  return value.toISOString().slice(0, 10);
}

export async function scheduleAnswer(period: Period, ports: CalendarWorkspacePorts, signal: AbortSignal): Promise<string> {
  const view = decodeCalendarSourceView(await ports.view({ signal }));
  signal.throwIfAborted();
  if (!view.sources.length) return 'No calendar is available to this account.';
  if (view.sources.length !== 1) return 'Open Calendar to choose which schedule to view.';
  const [source] = view.sources;
  const kind = period.endsWith('week') ? 'week' : 'day';
  if (!source.supported_window_kinds.includes(kind)) return 'Open Calendar to choose an available view.';
  const chosenDate = offset(source.today, period === 'tomorrow' ? 1 : period === 'next week' ? 7 : 0);
  const ceiling = source.supported_ceilings.includes('summary') ? 'summary' : 'freebusy';
  if (!source.supported_ceilings.includes(ceiling)) return 'Open Calendar to view this schedule.';
  const result = decodeCalendarRead(await ports.read({ signal, sourceId: source.id, chosenDate, kind, ceiling }), source);
  signal.throwIfAborted();
  const zone = source.calendar_timezone;
  const localDay = new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' });
  const iso = (instant: string) => {
    const fields = localDay.formatToParts(new Date(instant));
    return ['year','month','day'].map(key => fields.find(f => f.type === key)?.value).join('-');
  };
  const start = iso(result.window.start);
  if (chosenDate < start || chosenDate >= iso(result.window.end) ||
      offset(start, kind === 'day' ? 1 : 7) !== iso(result.window.end)) throw new Error('Unexpected calendar dates.');
  const dateLabel = (date: string) => new Intl.DateTimeFormat('en-US', {
    timeZone: 'UTC', weekday: 'short', month: 'short', day: 'numeric',
  }).format(new Date(date + 'T00:00:00Z'));
  const clock = new Intl.DateTimeFormat('en-US', { timeZone: zone, hour: 'numeric', minute: '2-digit' });
  const rows = result.items.map(item => {
    if (item.projection === 'details' || (ceiling === 'freebusy' && item.projection !== 'freebusy')) throw new Error('Unexpected calendar detail.');
    const title = item.projection === 'freebusy' ? 'Busy' : item.title?.replace(/\s+/g, ' ').trim() || 'Untitled event';
    const span = item.span;
    const day = span.kind === 'date' ? span.start : iso(span.start);
    const visibleDay = day < start ? start : day;
    const when = span.kind === 'date' ? 'All day' : day < start ? 'Ongoing' : clock.format(new Date(span.start));
    const prefix = kind === 'week' ? dateLabel(visibleDay) + ' · ' : '';
    return { order: visibleDay + (span.kind === 'date' ? '' : span.start), line: prefix + when + ' — ' + title };
  });
  const dates = kind === 'day' ? dateLabel(start) : dateLabel(start) + ' to ' + dateLabel(offset(start, 6));
  if (!rows.length) return 'No events on your calendar for ' + dates + '.';
  rows.sort((a,b) => a.order.localeCompare(b.order));
  return [dates + ' · ' + zone, ...rows.slice(0, 25).map(row => row.line), ...(rows.length > 25 ? ['Open Calendar for the remaining events.'] : [])].join('\n');
}
