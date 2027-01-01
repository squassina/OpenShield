import { afterAll, expect, it } from 'vitest';
import { checkBlocks, cleanUp } from '../scripts/gatewayVm.ts';

// Importing the script creates its temporary directory.
afterAll(cleanUp);

it('refuses a router check that passes without a block', async () => {
  const pass = async () => undefined;
  await expect(checkBlocks({ assertBlocked: pass, assertRemoved: pass, assertStillThere: pass })).rejects.toThrow(
    'assertBlocked must fail while there is no block',
  );
});
