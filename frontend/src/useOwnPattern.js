import { useEffect, useState } from 'react';
import { readOwnPattern, onOwnPatternChange } from './ownPattern';

/** Your own pattern variant, updated when you change it in Account. */
export default function useOwnPattern(userId) {
  const [variant, setVariant] = useState(() => readOwnPattern(userId));
  useEffect(() => {
    setVariant(readOwnPattern(userId));
    return onOwnPatternChange(setVariant);
  }, [userId]);
  return variant;
}
