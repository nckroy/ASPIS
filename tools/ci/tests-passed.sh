#!/bin/sh
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

# Whether both halves of `cargo xtask test` passed, for ci.yml's job "Host and
# QEMU tests", which the main branch requires by that name. Each half is a job
# of its own, and must have succeeded. It may also have been skipped, but only
# for a change that touches only documents (code-changed.sh). A half that
# failed, was canceled or was skipped for any other reason fails this one.
#
# The tests in QEMU are a job with a matrix of two shards. GitHub gives them one
# result, which is success only if each of the two succeeded.
#
# A required check that GitHub skips passes. So that job always runs, and this
# script decides.
#
# Usage: tests-passed.sh <code> <result of the host tests> <of those in QEMU>
#
# <code> is code-changed.sh's: "false" for a change of documents only, and
# empty if that couldn't be told. The results are GitHub's words for a job
# that has ended: success, failure, cancelled or skipped.

set -eu
if [ $# -ne 3 ]; then
	echo "usage: tests-passed.sh <code> <host tests> <tests in QEMU>" >&2
	exit 2
fi
code=$1

status=0
half() {
	case $2 in
	success) echo "$1: passed" ;;
	skipped)
		if [ "$code" = false ]; then
			echo "$1: skipped, since the change touches only documents"
		else
			echo "$1: skipped, though the change touches more than documents"
			status=1
		fi
		;;
	*)
		echo "$1: didn't pass: ${2:-no result}"
		status=1
		;;
	esac
}
half "Host tests" "$2"
half "Tests in QEMU" "$3"
exit $status
