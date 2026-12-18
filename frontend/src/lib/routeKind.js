// What kind of path a WebRTC link rides, from its selected candidate pair's
// two candidate types. The one place the rule lives: relay if either end is a
// relay candidate, `local` for host-to-host (the same network), else `direct`.
// ("local" here is an ICE fact, the pair's types; the daemon's `lan` means a
// link met by local discovery. Same word family, a different fact.)
export function routeOfCandidateTypes(localType, remoteType) {
  if (localType === 'relay' || remoteType === 'relay') return 'relayed'
  if (localType === 'host' && remoteType === 'host') return 'local'
  return 'direct'
}
