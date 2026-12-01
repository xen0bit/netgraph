package release

// currentKey is the public half of the key netgraph signs its releases with.
// Its private half is the release workflow's NETGRAPH_RELEASE_KEY secret.
//
// A variable, so a lab can build a server and client that trust a key it made
// (-ldflags -X github.com/xen0bit/netgraph/internal/release.currentKey=...):
// test/e2e signs a release of its own builds with one. Whoever controls the
// build flags controls the binary already; a release build sets nothing here.
var currentKey = "netgraph-release-pub:1/xKMOSYl9rIt5rcOAtMKEFxOMIVZ6ej07cTW3Bbe3I="
