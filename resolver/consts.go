package resolver

const (
	httpInputQuery = "inputURL"

	DnsCloudFlare   = "1.1.1.1"
	DnsGoogleServer = "8.8.8.8"

	// maxUDPSize is the largest UDP message sent or asked for; it avoids IP
	// fragmentation (the value agreed for DNS flag day 2020).
	maxUDPSize = 1232

	// How long clients may keep our own answers, in seconds. The first is
	// short so that unblocking or pausing works soon.
	blockedTTL = 10
	localTTL   = 60
)
