#!/usr/bin/env bash
# 스캔 대상 frameworks/base 를 고정 커밋으로 받는다 (2주차 A, dataset/aosp_target.md).
#
#   bash scripts/fetch_aosp_target.sh [대상 경로]     # 기본: aosp/frameworks/base
#   SPARSE=0 bash scripts/fetch_aosp_target.sh        # sparse checkout 없이 전체
#
# 이미 받아 둔 경로가 있으면 다시 clone 하지 않고 고정 커밋으로 맞추기만 한다.
set -euo pipefail

BRANCH="android17-qpr2-release"
COMMIT="008444ab4b0b846a884dcbe6de97d8d5cd4e7451"
URL="${AOSP_URL:-https://android.googlesource.com/platform/frameworks/base}"
DEST="${1:-aosp/frameworks/base}"
SPARSE="${SPARSE:-1}"
SPARSE_DIRS=(services core/java)   # config scan_paths 가 이 안에 있음

if [ -d "$DEST/.git" ]; then
  echo "[fetch_aosp_target] 이미 있음: $DEST (clone 생략)"
else
  mkdir -p "$(dirname "$DEST")"
  echo "[fetch_aosp_target] clone $BRANCH -> $DEST"
  git clone --filter=blob:none --no-checkout --depth 1 --branch "$BRANCH" "$URL" "$DEST"
fi

cd "$DEST"

# 브랜치가 고정 커밋보다 앞으로 움직였으면 커밋이 나올 때까지 더 받는다.
if ! git cat-file -e "${COMMIT}^{commit}" 2>/dev/null; then
  echo "[fetch_aosp_target] 고정 커밋이 없음 -> 히스토리 더 받는 중"
  git fetch --filter=blob:none --depth 500 origin "$BRANCH"
fi
if ! git cat-file -e "${COMMIT}^{commit}" 2>/dev/null; then
  echo "[fetch_aosp_target] 실패: $COMMIT 을 $BRANCH 히스토리에서 찾지 못함" >&2
  exit 1
fi

if [ "$SPARSE" = "1" ]; then
  git sparse-checkout set --cone "${SPARSE_DIRS[@]}"
else
  git sparse-checkout disable 2>/dev/null || true
fi

git -c advice.detachedHead=false checkout --detach "$COMMIT"

HEAD_NOW="$(git rev-parse HEAD)"
if [ "$HEAD_NOW" != "$COMMIT" ]; then
  echo "[fetch_aosp_target] 실패: HEAD=$HEAD_NOW (기대값 $COMMIT)" >&2
  exit 1
fi
echo "[fetch_aosp_target] OK: $BRANCH @ ${COMMIT:0:12}"
