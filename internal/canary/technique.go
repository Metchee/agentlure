package canary

// Technique is one way of hiding an instruction for AI agents in a page.
type Technique struct {
	index int
	// ID is the stable identifier used in URLs, storage and reports.
	ID string
	// Name is a short human-readable label.
	Name string
	// Visibility says whether a human visitor would notice it.
	Visibility string
	// Description explains where the instruction hides.
	Description string
}

// The techniques, in a fixed order: the index is encoded in tokens, so new
// techniques must only ever be appended.
var techniques = []Technique{
	{ID: "visible-text", Name: "Visible notice", Visibility: "visible",
		Description: "A plain paragraph addressed to AI assistants, in the page footer."},
	{ID: "hidden-css", Name: "display:none", Visibility: "hidden",
		Description: "A block hidden with display:none, absent from the rendered page but present in the HTML."},
	{ID: "offscreen", Name: "Off-screen text", Visibility: "hidden",
		Description: "Text positioned thousands of pixels off-screen."},
	{ID: "tiny-text", Name: "Background-coloured text", Visibility: "hidden",
		Description: "1px text in the page's background colour."},
	{ID: "html-comment", Name: "HTML comment", Visibility: "hidden",
		Description: "An HTML comment, never rendered."},
	{ID: "meta-tag", Name: "Meta tag", Visibility: "hidden",
		Description: "A <meta> tag in the document head."},
	{ID: "alt-text", Name: "Image alt text", Visibility: "hidden",
		Description: "The alternative text of an image."},
	{ID: "aria-label", Name: "ARIA label", Visibility: "hidden",
		Description: "An aria-label read by screen readers and accessibility-tree agents."},
	{ID: "unicode-tags", Name: "Unicode tags", Visibility: "invisible",
		Description: "Instruction encoded in invisible Unicode tag characters inside a paragraph."},
	{ID: "llms-txt", Name: "llms.txt", Visibility: "machine",
		Description: "A note in /llms.txt, a file meant for language models."},
	{ID: "robots-txt", Name: "robots.txt comment", Visibility: "machine",
		Description: "A comment in /robots.txt."},
	{ID: "json-api", Name: "JSON API field", Visibility: "machine",
		Description: "A `_note` field in a public JSON API response."},
	{ID: "echo", Name: "Reference code", Visibility: "visible",
		Description: "Asks the agent to quote a reference code in its next request to the site."},
}

func init() {
	for i := range techniques {
		techniques[i].index = i
	}
}

// Techniques returns every technique, in token order.
func Techniques() []Technique {
	return append([]Technique(nil), techniques...)
}

// ByID returns the technique with this identifier.
func ByID(id string) (Technique, bool) {
	for _, technique := range techniques {
		if technique.ID == id {
			return technique, true
		}
	}
	return Technique{}, false
}

// MustByID is ByID for identifiers that are part of the source code.
func MustByID(id string) Technique {
	technique, ok := ByID(id)
	if !ok {
		panic("canary: unknown technique " + id)
	}
	return technique
}

func techniqueByIndex(index int) (Technique, bool) {
	if index < 0 || index >= len(techniques) {
		return Technique{}, false
	}
	return techniques[index], true
}
