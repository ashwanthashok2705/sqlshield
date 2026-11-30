import {afterEach, beforeEach, expect, it, vi} from 'vitest';
import {waitFor} from '@testing-library/dom';
import script from '../../../demo/protected_app/static/demo.js?raw';

beforeEach(() => {
  document.body.innerHTML = '<form id="search-form"><input id="search"><button>Search</button></form><pre id="outcome"></pre><ul id="results"></ul>';
  vi.stubGlobal('AbortSignal', {timeout: vi.fn(() => undefined)});
});
afterEach(() => { vi.unstubAllGlobals(); document.body.replaceChildren(); });

function submit(text = 'Notebook') {
  (document.querySelector('#search') as HTMLInputElement).value = text;
  new Function(script)(); // Execute only the repository-owned static script in jsdom.
  document.querySelector('form')!.dispatchEvent(new Event('submit', {cancelable: true}));
}

it.each([
  ['ALLOW','PERMIT',true,200], ['MONITOR','PERMIT',true,200],
  ['REVIEW','HOLD',false,409], ['BLOCK','DENY',false,403],
  [null,'UNAVAILABLE',false,503], [null,'UNAVAILABLE',null,503],
])('renders %s / %s without deciding execution', async (decision, outcome, executed, status) => {
  const fetch = vi.fn().mockResolvedValue({ok: status === 200, json: async () => ({decision, outcome, executed,
    explanation: 'Safe server explanation', results: executed ? [{name: 'Notebook', price: 5}] : []})});
  vi.stubGlobal('fetch', fetch);
  submit();
  await waitFor(() => expect(document.querySelector('#outcome')!.textContent).toContain(`Outcome: ${outcome}`));
  expect(document.querySelector('#outcome')!.textContent).toContain(`Executed: ${executed === null ? 'unknown' : executed}`);
  expect(document.querySelectorAll('#results li').length).toBe(executed ? 1 : 0);
  const [url, options] = fetch.mock.calls[0];
  expect(url).toBe('/api/search');
  expect(options.headers).toEqual({'Content-Type': 'application/json'});
  expect(JSON.parse(options.body)).toEqual({search: 'Notebook'});
});

it('uses text nodes for user text and result names', async () => {
  const text = '<img src=x onerror=alert(1)>';
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ok: true, json: async () => ({decision:'ALLOW', outcome:'PERMIT', executed:true,
    results:[{name:text, price:5}]})}));
  submit(text);
  await waitFor(() => expect(document.querySelector('#results')!.textContent).toContain(text));
  expect(document.querySelector('#outcome')!.textContent).toContain(text);
  expect(document.querySelectorAll('img').length).toBe(0);
});

it('does not claim no execution or automatically retry after a lost response', async () => {
  const fetch = vi.fn().mockRejectedValue(new Error('synthetic disconnect'));
  vi.stubGlobal('fetch', fetch);
  submit();
  await waitFor(() => expect(document.querySelector('#outcome')!.textContent).toContain('Execution status is unknown'));
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(document.querySelectorAll('#results li').length).toBe(0);
});
