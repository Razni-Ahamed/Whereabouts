// Mirrors the message types of the `whereabouts-ipc` crate.

export interface Status {
  uptime_secs: number;
  events: number;
  dropped: number;
  unreadable: number;
  rejected: number;
  over_limit: number;
  unattributed: number;
  active_flows: number;
  kernel_events_protected: boolean;
  /** Whether finished connections are being saved now. */
  saving: boolean;
  /** The user's choice to save history; null until chosen (saved meanwhile). Missing from older services. */
  save_history?: boolean | null;
  tracker_domains: number;
  /** Saved blocking rules (0 from a 0.1 service). */
  block_rules: number;
  blocking_paused: boolean;
  /** Whether connections are checked against Spamhaus DROP (once downloaded). */
  drop_list: boolean;
  lists: ListsView;
}

/** List updates: the user's switches (null until chosen) and what was downloaded. */
export interface ListsView {
  data_updates: boolean | null;
  drop_updates: boolean | null;
  data_version: string | null;
  data_checked_secs: number | null;
  drop_fetched_secs: number | null;
  problem: string | null;
  checking: boolean;
}

export type DomainTrust = 'verified' | 'app_reported' | 'guessed';

/** A Windows service: its key (`wuauserv`) and its name ("Windows Update"). */
export interface ServiceName {
  key: string;
  name: string;
}

export interface FlowView {
  pid: number;
  app: string;
  /** The program's full path, when the service knows it. */
  path: string | null;
  publisher: string;
  publisher_confirmed: boolean;
  protocol: string;
  domain: string | null;
  domain_trust: DomainTrust | null;
  /** The name `domain` points to that revealed the tracker or company behind it. */
  via?: string | null;
  owner: string | null;
  country: string | null;
  remote: string;
  bytes_sent: number;
  bytes_received: number;
  active: boolean;
  /** Made by the app's web content (its WebView2); app, path and publisher are the app's. */
  web_content?: boolean;
  /** Made by Windows' own svchost, which runs other Windows services. */
  is_svchost?: boolean;
  /** For svchost: the services in its process; empty when Windows couldn't tell. */
  services?: ServiceName[];
}

/** Saved totals for one program file (told apart by its path). */
export interface AppTotals {
  app: string;
  /** The program's full path, if saved. Missing from older services, which totalled by file name. */
  path?: string | null;
  publisher: string | null;
  flows: number;
  destinations: number;
  bytes_sent: number;
  bytes_received: number;
}

/** Why the service could not be reached. */
export type ProblemKind = 'not_running' | 'access_denied' | 'untrusted' | 'refused' | 'lost' | 'other';

export interface Problem {
  kind: ProblemKind;
  message: string;
}

/** What a blocking rule blocks. */
export type RuleSpec =
  | { kind: 'app'; path: string }
  | { kind: 'domain'; name: string; app: string | null }
  | { kind: 'address'; ip: string; app: string | null }
  | { kind: 'service'; name: string };

export interface RuleView {
  id: number;
  rule: RuleSpec;
  /** Seconds since 1970. */
  created_secs: number;
  /** For a domain rule: how many of its addresses are blocked now. */
  blocked_addresses: number;
  /** For a service rule: the service's name for people. */
  label?: string | null;
  /** Why the rule is not (fully) applied now. */
  lifted?: string | null;
}

/** A rule the service saved, or already had (then nothing new was blocked). */
export interface Added {
  id: number;
  already: boolean;
}

export interface Rules {
  rules: RuleView[];
  paused: boolean;
}

export type Severity = 'info' | 'medium' | 'high' | 'critical';
export type AlertKind = 'tracker' | 'bad_network' | 'faked_dns' | 'unattributed' | 'behaviour';

/** One reason behind a behaviour alert. */
export interface ReasonView {
  /** new_site, new_company, new_country, upload_spike, ratio_flip, beaconing, unusual_time, random_name, binary_changed, impostor or impostor_unchecked. */
  signal: string;
  /** The domain, company, country code or hour concerned. */
  value: string | null;
  /** What was seen (e.g. bytes sent in the hour). */
  observed: number | null;
  /** What is usual for this app. */
  usual: number | null;
  count: number | null;
}

export interface AlertView {
  id: number;
  /** Seconds since 1970. */
  created_secs: number;
  kind: AlertKind;
  severity: Severity;
  app: string | null;
  path: string | null;
  /** The domain or address concerned. */
  target: string | null;
  /** A company, a listing, a count. */
  detail: string | null;
  dismissed: boolean;
  /** Whether "this is fine" also stops alerts like it. */
  can_allow: boolean;
  /** Why a behaviour alert was raised. Missing from older services. */
  reasons?: ReasonView[];
  /** How many more times it happened after the alert was raised. Missing from older services. */
  seen_again?: number;
  /** Reasons left out because the alert holds only the most severe few. Missing from older services. */
  dropped_reasons?: number;
}

/** The app's own settings (per Windows user). */
export interface AppSettings {
  /** Whether Windows starts the app in the tray at sign-in. */
  start_at_sign_in: boolean;
  /** False for a developer build: only the installed app can start at sign-in. */
  can_start_at_sign_in: boolean;
  notifications: boolean;
  /** Whether notifications may name apps and sites. */
  show_names: boolean;
  first_run_done: boolean;
}

export interface Live {
  version: string;
  status: Status;
  flows: FlowView[];
  /** Process IDs that are Whereabouts: the app, its WebView2 helpers, the service. */
  own_pids: number[];
}

export type GoesAnywhereChoice = 'auto' | 'on' | 'off';

/** One destination in a behaviour profile. */
export interface ProfileItemView {
  /** The domain, company or country code. */
  value: string;
  /** Seconds since 1970. */
  last_seen_secs: number;
  /** learned, allowed (the user said it is fine) or pending (raised an alert). */
  state: string;
}

/** What Whereabouts learned is usual for one program. */
export interface ProfileView {
  path: string;
  app: string;
  /** Still in its first week: no behaviour alerts meanwhile. */
  learning: boolean;
  /** Seconds since 1970. */
  learning_ends_secs: number;
  /** Seconds since 1970. */
  learned_since_secs: number;
  /** Whether new sites, companies and countries are expected of it. */
  goes_anywhere: boolean;
  goes_anywhere_choice: GoesAnywhereChoice;
  recognised_browser: boolean;
  sites: ProfileItemView[];
  companies: ProfileItemView[];
  countries: ProfileItemView[];
  usual_sent_per_hour: number | null;
  busiest_sent_per_hour: number | null;
  /** The share of its active hours in each local hour (24 numbers). */
  active_hours: number[];
}
