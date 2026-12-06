#!/usr/bin/env bash
#
# The tests that exist only in a release build: the embed_frontend side of
# internal/server/webui. Run from the repo root after `npm run build` in web/
# has produced web/out.
#
# Without the tag the TestEmbedded_* tests are not even compiled, so no other
# CI step exercises the UI the image ships. With the tag but without the
# staged export, dist/ holds only .keep: the build succeeds and the tests
# fail. And a skip would be indistinguishable from a pass in the check list,
# so this asserts that every test it exists for actually PASSED.
set -euo pipefail

work=${RUNNER_TEMP:-$(mktemp -d)}

# The export goes where embed.go's //go:embed all:dist reads it, as
# `make build-prod` does. rm first: cp -r into an existing dist nests the
# export at dist/out and the static handler finds no index.html. .keep goes
# back so the tracked placeholder does not show up as deleted.
rm -rf internal/server/webui/dist
cp -r web/out internal/server/webui/dist
touch internal/server/webui/dist/.keep

log="$work/embedded-assets-tests.log"
go test -count=1 -v -tags embed_frontend \
	-run '^TestEmbedded_' \
	./internal/server/webui/ 2>&1 | tee "$log"

# Past here go test exited 0 (pipefail). Now check it ran what it is for.
failed=0

if grep -q -- '--- SKIP' "$log"; then
	echo "::error::a test SKIPPED in the embedded-assets build; the UI was not embedded"
	grep -- '--- SKIP' "$log"
	failed=1
fi

# Every TestEmbedded_* is read from the source, so a new one is held to the
# same requirement without editing this list.
expected=()
while IFS= read -r name; do
	expected+=("$name")
done < <(sed -n 's/^func \(TestEmbedded_[A-Za-z0-9_]*\)(.*/\1/p' internal/server/webui/*_test.go)

if [ "${#expected[@]}" -lt 1 ]; then
	echo "::error::found no TestEmbedded_* tests in internal/server/webui"
	failed=1
fi

for name in "${expected[@]}"; do
	if ! grep -q -- "--- PASS: $name " "$log"; then
		echo "::error::$name did not PASS"
		failed=1
	fi
done

if [ "$failed" -ne 0 ]; then
	exit 1
fi
echo "All ${#expected[@]} embedded-asset tests passed: ${expected[*]}"
