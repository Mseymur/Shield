/**
 * What the send gate says. A new account key ("Send anyway" makes Shield trust it from now on) is said plainly;
 * otherwise a changed safety number, which usually means a new device.
 */
export function keyGateWords(changes, nameOf) {
  const names = (list) => list.map((change) => nameOf(change.userId)).join(', ');
  const newKeys = changes.filter((change) => change.newAccountKey);
  if (newKeys.length) {
    return {
      title: newKeys.length === 1 ? `${names(newKeys)} is using a new account key on this device.`
        : `${names(newKeys)} are using new account keys on their devices.`,
      body: `If you send, Shield will trust ${newKeys.length === 1 ? 'it' : 'them'} from now on. Check ${
        newKeys.length === 1 ? 'their safety number' : 'their safety numbers'} first if this is unexpected.`,
      cancelLabel: 'Check safety number',
    };
  }
  return {
    title: changes.length === 1 ? `${nameOf(changes[0].userId)}’s safety number changed. Send anyway?`
      : `Safety numbers changed for ${names(changes)}. Send anyway?`,
    body: 'This usually means they signed in on a new device. To be sure it’s them, compare safety numbers in person or on a call.',
    cancelLabel: 'Verify',
  };
}
