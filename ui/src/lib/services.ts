// Which Windows service made a connection of svchost, the Windows program
// that runs other services. Nothing is guessed: if Windows couldn't say, it
// is just "Windows service".
import type { FlowView, ServiceName } from './types';

type Source = Pick<FlowView, 'is_svchost' | 'services'>;

const withKey = (service: ServiceName) => `${service.name} (${service.key})`;

/** The service line of a connection and its tooltip; null for other programs. */
export function serviceLabel(flow: Source): { text: string; title: string } | null {
  if (!flow.is_svchost) return null;
  const services = flow.services ?? [];
  const [first] = services;
  if (!first) return { text: 'Windows service', title: "Windows couldn't say which service this is" };
  if (services.length === 1) return { text: first.name, title: withKey(first) };
  const some = services
    .slice(0, 2)
    .map((s) => s.name)
    .join(', ');
  return {
    text: `One of ${services.length}: ${some}${services.length > 2 ? '…' : ''}`,
    title: services.map(withKey).join('\n'),
  };
}

/** Whether a search for `query` (lower case) finds this connection's service. */
export function matchesService(flow: Source, query: string): boolean {
  const label = serviceLabel(flow);
  return label !== null && `${label.text}\n${label.title}`.toLowerCase().includes(query);
}
