#!/usr/bin/env sh

# Release a version with git flow, as for sn-cli:
#
# 1. start a release branch, and set the release version in Cargo.toml and Cargo.lock;
# 2. finish the release: merge it into main and develop, with a signed tag of the version;
# 3. set the next development version on develop, such as 0.1.1-dev.0;
# 4. push main, develop and the tag.
#
# The tag's build makes a draft pre-release with every archive. Publishing that release on GitHub
# then updates the Homebrew tap.
#
# usage: config/tools/release.sh [-n] VERSION
#
#   -n  a dry run, which changes nothing

set -e

SN_HOME="${SN_HOME:-$(dirname "$0")/../..}"
DRY_RUN=""

while getopts ":n" opt; do
	case $opt in
		n) DRY_RUN="1";;
		*)
			echo "Unknown argument -${OPTARG}"
			exit 1
	esac
done
shift $(($OPTIND - 1))

version="$1"
if [ -z "$version" ]; then
	echo 'Pass release version as argument.'
	exit 1
fi

# portable sed -i
case $(sed --help 2>&1) in
  *GNU*) sed_i () { sed -i "$@"; };;
  *) sed_i () { sed -i '' "$@"; };;
esac

updateVersion () {
	echo "RELEASE: Update Cargo.toml version to $1"
	if [ -z "$DRY_RUN" ]; then
		# the package's version is the only line that starts with "version ="
		sed_i -e 's/^version = .*/version = "'"$1"'"/' Cargo.toml
		# Cargo.lock holds the version too, and release builds use --locked
		cargo update --workspace --offline --quiet
	fi
}

commitVersion () {
	if [ -z "$DRY_RUN" ]; then
		git add Cargo.toml Cargo.lock
		# the version may be set already, as it was for the first release
		git diff --cached --quiet || git commit -S -m "$1"
	fi
}

nextDevVersion () {
	major=${1%%.*}
	rest=${1#*.}
	minor=${rest%%.*}
	patch=${rest#*.}
	patch=${patch%%[!0-9]*}
	echo "$major.$minor.$((patch + 1))-dev.0"
}

doRelease () {
	cd "$SN_HOME"
	if [ -n "$DRY_RUN" ]; then
		echo "RELEASE: DRY RUN: no changes will be made."
	fi

	echo "RELEASE: start release $version"
	if [ -z "$DRY_RUN" ]; then
		git flow release start "$version"
	fi

	updateVersion "$version"

	echo "RELEASE: commit release version changes."
	commitVersion 'Bump version for next release.'
	if [ -z "$DRY_RUN" ]; then
		git flow release finish -s
		git switch develop
	fi

	updateVersion "$(nextDevVersion "$version")"

	echo "RELEASE: commit development version changes."
	commitVersion 'Bump version for next development cycle.'
	if [ -z "$DRY_RUN" ]; then
		git push origin main develop
		git push origin "$version"
	fi
}

(doRelease)
