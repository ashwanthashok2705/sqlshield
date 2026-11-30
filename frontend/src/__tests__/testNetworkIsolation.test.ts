import axios from 'axios';
import {it, expect} from 'vitest';

it('rejects unmocked Axios transport without contacting any endpoint', async () => {
  await expect(axios.create().get('http://network.invalid/api')).rejects.toThrow('Network disabled');
});
