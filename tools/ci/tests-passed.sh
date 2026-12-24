#!/bin/sh
# SPDX-FileCopyrightText: 2026 Nicole Roy
# SPDX-License-Identifier: MPL-2.0

# Whether every job that a check of ci.yml stands for has passed: the host tests
# and the tests in QEMU for "Host and QEMU tests", which the main branch requires
# by that name, and the two halves of the fuzzing for "Fuzz targets", which it
# can require by its name too. Each job must have succeeded. It may also have
# been skipped, but only for a change that touches only documents
# (code-changed.sh). One that failed, was canceled or was skipped for any other
# reason fails the check.
#
# GitHub gives a job with a matrix one result, which is success only if each
# job of the matrix succeeded.
#
# A required check that GitHub skips passes. So those jobs always run, and
# this script decides.
#
# Usage: tests-passed.sh <code> (<name> <result>)...
#
# <code> is code-changed.sh's: "false" for a change of documents only, and
# empty if that couldn't be told. The results are GitHub's words for a job
# that has ended: success, failure, cancelled or skipped.

set -eu
if [ $# -lt 3 ] || [ $(($# % 2)) -eq 0 ]; then
	echo "usage: tests-passed.sh <code> (<name> <result>)..." >&2
	exit 2
fi
code=$1
shift

status=0
while [ $# -gt 0 ]; do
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
	shift 2
done
exit $status
