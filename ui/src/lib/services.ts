// Which Windows service made a connection of svchost, the Windows program
// that runs other services. Nothing is guessed: if Windows couldn't say, it
// is just "Windows service".
import type { FlowView, RuleView, ServiceName } from './types';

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

/** The rule name of Windows Update and its helpers. */
export const UPDATE_RULE = '@windows-update';
const UPDATE_SERVICES = ['wuauserv', 'usosvc', 'waasmedicsvc', 'bits', 'dosvc'];

/** The service blocks to offer for a connection. */
export function serviceChoices(flow: Source): { name: string; title: string }[] {
  if (!flow.is_svchost) return [];
  const services = flow.services ?? [];
  const choices = services.map((s) => ({ name: s.key, title: `Everything ${s.name} connects to` }));
  if (services.some((s) => UPDATE_SERVICES.includes(s.key.toLowerCase()))) {
    choices.push({ name: UPDATE_RULE, title: 'Windows Update and its helpers' });
  }
  return choices;
}

type Lifting = Pick<RuleView, 'id' | 'lifted'>;

/** Why rules are lifted that were not lifted before. */
export function newlyLifted(before: Lifting[], after: Lifting[]): string[] {
  return after
    .filter((rule) => rule.lifted && !before.find((old) => old.id === rule.id)?.lifted)
    .map((rule) => rule.lifted ?? '');
}
