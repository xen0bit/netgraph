package sensor

import (
	"context"
	"encoding/hex"
	"log/slog"
	"time"

	"github.com/xen0bit/netgraph/internal/wifi"
	"github.com/xen0bit/netgraph/internal/wire"
)

// SyncWiFiKeys fetches the server's Wi-Fi keys, replaces the keyring's PMKs
// and WEP keys with them, and installs the pairwise keys it can re-derive
// from the stored handshake nonces. A handshake for a network with no PMK is
// skipped, since nothing can be derived without it. It is best-effort: a
// fetch error is logged at debug, the keys already held are kept, and the
// next refresh retries. It reports how many networks and pairwise keys it
// loaded, and whether the fetch succeeded.
func SyncWiFiKeys(ctx context.Context, shipper *wire.Shipper, keys *wifi.Keyring, log *slog.Logger, since *int64) (networks, pairwise int, ok bool) {
	// Overlap by a minute: a record can be committed while the fetch is
	// in flight, and received timestamps are millisecond-granular.
	until := time.Now().Add(-time.Minute).UnixMilli()
	got, err := shipper.FetchWiFiKeysSince(ctx, *since)
	if err != nil {
		log.Debug("fetch wifi keys", "err", err)
		return 0, 0, false
	}
	*since = until
	sec := &wifi.Secrets{PMKs: map[string][]byte{}}
	for _, p := range got.PMKs {
		if b, err := hex.DecodeString(p.PMK); err == nil && len(b) == 32 && p.SSID != "" {
			sec.Add(p.SSID, b)
		}
	}
	for _, w := range got.WEP {
		if b, err := wifi.ParseWEPKey(w.Index, w.Key); err == nil {
			sec.WEP[w.Index] = b
		}
	}
	keys.SetSecrets(sec)
	loaded := 0
	for _, r := range got.Handshakes {
		an, err1 := hex.DecodeString(r.ANonce)
		sn, err2 := hex.DecodeString(r.SNonce)
		if err1 != nil || err2 != nil {
			continue
		}
		if ok, err := keys.LoadHandshakeCipher(r.BSSID, r.STA, r.SSID, an, sn, r.KeyVersion, r.Cipher); err == nil && ok {
			loaded++
		}
	}
	// Group keys arrive still wrapped with a client's KEK; unwrapping
	// re-derives that KEK from our own PMK.
	groups := 0
	for _, g := range got.GroupKeys {
		rec, ok := wifi.GroupKeyFromWire(g)
		if !ok {
			continue
		}
		if ok, err := keys.LoadGroupKey(rec); err == nil && ok {
			groups++
		}
	}
	log.Debug("synced wifi keys", "networks", len(sec.PMKs), "pairwise", loaded, "group", groups)
	return len(sec.PMKs), loaded, true
}
