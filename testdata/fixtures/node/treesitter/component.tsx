// Vulnerable sample for pqcscope fixtures. Not production code.
import * as nodeCrypto from 'crypto';
import type { ReactElement } from 'react';

export function Fingerprint({ value }: { value: string }): ReactElement {
  const digest = nodeCrypto.createHash('md5').update(value).digest('hex'); // EXPECT MD5 in TSX
  return <span title="createHash('sha1') is only text here">{digest}</span>;
}
