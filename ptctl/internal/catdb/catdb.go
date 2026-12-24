// Package catdb holds the URL category database's data formats as ptctl and
// ptagent exchange them (pure Go). What the files mean and how they are
// built and read is ptcatdb's (Rust, portti/catdb); ptctl calls it through
// package ptcatdb (cgo).
package catdb

// Correction: a global fix of the database (the host and everything below
// it is in exactly these categories; empty = none).
type Correction struct {
	Host       string   `json:"host"`
	Categories []string `json:"categories"`
}

// CatInfo: one category's trie in a version (Rust build::CatInfo).
type CatInfo struct {
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Bytes     uint64 `json:"bytes"`
	Entries   uint32 `json:"entries"`
	Nodes     uint32 `json:"nodes"`
	FeedHosts uint64 `json:"feed_hosts"`
}

// Manifest of a version (Rust build::Manifest).
type Manifest struct {
	Format       uint32             `json:"format"`
	Version      string             `json:"version"`
	FeedSHA256   string             `json:"feed_sha256"`
	Corrections  int                `json:"corrections"`
	Categories   map[string]CatInfo `json:"categories"`
	Unmapped     []string           `json:"unmapped"`
	InvalidLines uint64             `json:"invalid_lines"`
}

// CurFile / Current: what a gateway holds, `catdb/current.json` (Rust store::Current).
type CurFile struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Bytes  uint64 `json:"bytes"`
}

type Current struct {
	Version    string             `json:"version"`
	Categories map[string]CurFile `json:"categories"`
}

// Category of the taxonomy.
type Category struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	UT1  []string `json:"ut1"`
}

// Browse: a page of a category's entries or of its changes (Rust browse.rs).
type BrowseReq struct {
	Category string `json:"category"`
	Under    string `json:"under,omitempty"` // a suffix: it and below only
	After    string `json:"after,omitempty"` // the previous page's next
	Limit    int    `json:"limit,omitempty"` // 1..1000
}

type ListEntry struct {
	Host string `json:"host"`
	In   bool   `json:"in"` // false: an exception below an entry that is in
}

type ListPage struct {
	Entries []ListEntry `json:"entries"`
	Next    *string     `json:"next"`
}

type Change struct {
	Host string `json:"host"`
	Was  bool   `json:"was"`
	Now  bool   `json:"now"`
}

type DiffPage struct {
	Changes []Change `json:"changes"`
	Next    *string  `json:"next"`
	Scanned uint64   `json:"scanned"`
}
