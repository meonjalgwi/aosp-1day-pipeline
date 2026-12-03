#!/usr/bin/env bash
# 스캔 대상 frameworks/base 를 고정 커밋으로 받는다 (2주차 A, dataset/aosp_target.md).
#
#   bash scripts/fetch_aosp_target.sh [대상 경로]     # 기본: aosp/frameworks/base
#   SPARSE=0 bash scripts/fetch_aosp_target.sh        # sparse checkout 없이 전체
#
# 이미 받아 둔 경로가 있으면 다시 clone 하지 않고 고정 커밋으로 맞추기만 한다.
# 로컬 수정이 있으면 지우지 않고 오류로 멈춘다 (재현성).
set -euo pipefail

BRANCH="${AOSP_BRANCH:-android17-qpr2-release}"
COMMIT="${AOSP_COMMIT:-008444ab4b0b846a884dcbe6de97d8d5cd4e7451}"   # 값은 config.example.yaml scan 과 같게 유지
URL="${AOSP_URL:-https://android.googlesource.com/platform/frameworks/base}"
DEST="${1:-aosp/frameworks/base}"
SPARSE="${SPARSE:-1}"
SPARSE_DIRS=(services core/java)   # config scan.paths_by_template · scan.aidl_paths 가 이 안에 있음

EXISTED=0
if [ -d "$DEST/.git" ]; then
  EXISTED=1
  echo "[fetch_aosp_target] 이미 있음: $DEST (clone 생략)"
else
  mkdir -p "$(dirname "$DEST")"
  echo "[fetch_aosp_target] clone $BRANCH -> $DEST"
  git clone --filter=blob:none --no-checkout --depth 1 --branch "$BRANCH" "$URL" "$DEST"
fi

cd "$DEST"

# 로컬 수정이 있으면 멈춘다 (자동으로 지우지 않음)
check_clean() {
  local status
  status="$(git status --porcelain)"
  if [ -n "$status" ]; then
    echo "[fetch_aosp_target] 실패($1): $DEST 에 로컬 수정이 있습니다. 확인 후 직접 정리하세요." >&2
    echo "$status" | head -20 >&2
    exit 1
  fi
}
# 새로 clone 한 경우(--no-checkout)는 파일이 아직 없어서 검사하지 않음
if [ "$EXISTED" = "1" ]; then
  check_clean "checkout 전"
fi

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
check_clean "checkout 후"
echo "[fetch_aosp_target] OK: $BRANCH @ ${COMMIT:0:12}"
