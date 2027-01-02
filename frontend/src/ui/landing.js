// Where a visitor lands when the app opens, decided in one place.
//
// Temporary access keeps nothing across a reload: the session lives only in
// the tab that redeemed the code, and the host ends it once that tab is gone.
// So a guest who had a temporary session and opens the app again (a reload,
// or after the host ended it, or after it expired) has nothing to come back
// to. They are told so on Home, with the code box ready, instead of being
// sent to a Devices screen that lists nothing.
//
// Inputs, all read at mount:
//   deepLink        the page was opened with a code (link or initial code)
//   connected       localStorage 'tunlion.connected' is set: this browser has
//                   connected to something before
//   knownDevices    how many devices this browser remembers
//   temporaryEnded  localStorage 'tunlion.temporary' is set: a temporary
//                   session ran here and is gone now
// Returns { screen: 'home' | 'devices', notice: null | 'temporary-ended' }.

export const CONNECTED_KEY = 'tunlion.connected'
export const TEMPORARY_KEY = 'tunlion.temporary'

export function landing({ deepLink = false, connected = false, knownDevices = 0, temporaryEnded = false } = {}) {
  if (deepLink) return { screen: 'home', notice: null }
  if (temporaryEnded && knownDevices === 0) return { screen: 'home', notice: 'temporary-ended' }
  if (connected) return { screen: 'devices', notice: null }
  return { screen: 'home', notice: null }
}

// The same decision from this browser's storage. Storage that throws (a
// private window, blocked site data) reads as a first visit.
export function landingFromStorage(storage, { deepLink = false, knownDevices = 0 } = {}) {
  const read = (k) => { try { return storage ? storage.getItem(k) : null } catch { return null } }
  return landing({
    deepLink,
    connected: read(CONNECTED_KEY) === '1',
    knownDevices,
    temporaryEnded: read(TEMPORARY_KEY) === '1',
  })
}
