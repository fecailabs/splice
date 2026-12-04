package banner

const art = `
   ___ _ __ | (_) ___ ___
  / __| '_ \| | |/ __/ _ \
  \__ \ |_) | | | (_|  __/
  |___/ .__/|_|_|\___\___|
      |_|
`

func Render(version string, color bool) string {
	tag := "        github.com/fecailabs  v" + version
	if color {
		return "\x1b[34m" + art + "\x1b[0m\x1b[90m" + tag + "\x1b[0m\n"
	}
	return art + tag + "\n"
}
