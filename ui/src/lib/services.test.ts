import { test } from 'node:test';
import assert from 'node:assert/strict';
import { matchesService, serviceLabel } from './services.ts';

const svc = (key: string, name: string) => ({ key, name });
const flow = (services: { key: string; name: string }[] | undefined, is_svchost = true) => ({ is_svchost, services });

test('other programs have no service line', () => {
  assert.equal(serviceLabel(flow([], false)), null);
  assert.equal(serviceLabel({}), null, 'an older service sends neither field');
});

test('one service is named, with its key in the tooltip', () => {
  assert.deepEqual(serviceLabel(flow([svc('wuauserv', 'Windows Update')])), {
    text: 'Windows Update',
    title: 'Windows Update (wuauserv)',
  });
});

test('two services are both named', () => {
  assert.equal(serviceLabel(flow([svc('a', 'A'), svc('b', 'B')]))?.text, 'One of 2: A, B');
});

test('many services are shortened; the tooltip lists them all', () => {
  const label = serviceLabel(
    flow([svc('p', 'Power'), svc('q', 'Plug and Play'), svc('r', 'R'), svc('s', 'S'), svc('t', 'T')]),
  );
  assert.equal(label?.text, 'One of 5: Power, Plug and Play…');
  assert.equal(label?.title, 'Power (p)\nPlug and Play (q)\nR (r)\nS (s)\nT (t)');
});

test('an unknown service is never guessed', () => {
  const unknown = { text: 'Windows service', title: "Windows couldn't say which service this is" };
  assert.deepEqual(serviceLabel(flow([])), unknown);
  assert.deepEqual(serviceLabel(flow(undefined)), unknown);
});

test('search finds a service by name or key', () => {
  const update = flow([svc('wuauserv', 'Windows Update')]);
  assert.ok(matchesService(update, 'windows up'));
  assert.ok(matchesService(update, 'wuau'));
  assert.ok(!matchesService(update, 'bits'));
  assert.ok(matchesService(flow([]), 'windows service'), 'the shown text counts too');
  assert.ok(!matchesService(flow([], false), 'windows'));
});
