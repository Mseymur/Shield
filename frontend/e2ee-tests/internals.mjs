// ts-mls 2 exports no way to sign a hand-made key package or check a hand-made tree, which these tests need. Its files
// are reached by path here, and only here: the app itself uses the public API alone.
import { encode } from 'ts-mls';

import { signWithLabel } from '../node_modules/ts-mls/dist/src/crypto/signature.js';
import { keyPackageTBSEncoder } from '../node_modules/ts-mls/dist/src/keyPackage.js';

export { signLeafNodeKeyPackage } from '../node_modules/ts-mls/dist/src/leafNode.js';
export { validateRatchetTree } from '../node_modules/ts-mls/dist/src/validation.js';

export const signKeyPackage = async (tbs, signKey, signature) => (
  { ...tbs, signature: await signWithLabel(signKey, 'KeyPackageTBS', encode(keyPackageTBSEncoder, tbs), signature) });
