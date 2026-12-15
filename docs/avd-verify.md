# M8 AVD 동적 확인 자동화 (verify-avd)

정적 후보(M6) → 도달성(M3) → 논리 필터 뒤에 남은 후보가 실제 기기에서도 그렇게 동작하는지 확인하는 단계입니다.
지금은 **타입 없이 Parcelable 을 읽는 후보**(api_usage, `readParcelable` 계열, CVE-2023-40109 와 같은 종류)를 대상으로 합니다.

후보 위치가 들어가는 산출물(probes.json, 생성 앱 소스, logcat, 판정 결과)은 저장소 밖에 둡니다 (L5).

## 흐름

데스크톱 앱(`aosp1day app`, Windows exe)에서는 옵션 "에뮬레이터 확인" 을 켜면 아래 1~3 을 `verify-avd run` 한 단계로 자동 실행합니다
(사용자 PC 안에서만 돌고 결과도 앱 폴더에만 씀). 명령줄로는:

```bash
# 1. 계획 + 시험 앱 + PC 실행 묶음 (이 단계는 PC 가 필요 없음)
python -m aosp1day verify-avd plan --candidates <후보.json> --aosp-root <frameworks/base> --out <저장소 밖 폴더>

# 2. 묶음 폴더를 Windows PC 로 옮겨 run.bat 더블클릭 -> out\logcat.txt

# 3. 판정 (미리 정한 기준)
python -m aosp1day verify-avd judge --plan <폴더>/probes.json --logcat <폴더>/out/logcat.txt --out avd_results.json \
    --candidates <후보.json> --candidates-out <후보_avd.json>     # filters.avd 기록 (선택)
```

## plan: 무엇을 보내는지 정하는 방법

1. **Parcel 앞부분**: 후보 줄을 품은 Parcel 생성자(또는 `createFromParcel`, 없으면 Parcel 을 넘겨 부르는 쪽으로 최대 3단계 올라감)에서
   후보 줄 앞까지 Parcel 을 읽는 순서를 소스(Tree-sitter)에서 뽑아, 같은 순서로 0·null 을 씁니다.
   - `if (in.readInt() != 0) {...}` 처럼 읽은 값에 따른 분기는 0 을 넣었을 때 가는 쪽을 따라갑니다. 후보가 분기 안쪽이면 조건을 참으로 만드는 값(1)을 넣습니다.
   - `if (Flags.x())` 같은 기능 플래그 분기는 앱이 기기에서 플래그 값을 읽어 그대로 따라갑니다.
   - Parcel 을 넘기는 같은 파일 안의 메서드는 안으로 따라 들어갑니다. 모르는 호출·분기는 경고로 남깁니다.
2. **Binder 호출**: 그 Parcelable 을 `in` 인자로 직접 받는 AIDL 메서드를 찾습니다. 트랜잭션 코드는 AIDL 선언 순서(또는 `= N`)로 정하고,
   앞 인자도 0·null 로 채웁니다. 생성된 스텁은 인자를 모두 푼 뒤 구현을 부르므로 후보 줄은 권한 검사 전에 실행됩니다.
   - 서비스를 얻을 이름은 `IFoo.Stub.asInterface(` 근처의 `Context.X` / 문자열 / 상수로 추정합니다. 이름을 아는(=system_server 가 받는) 인터페이스를 먼저 고릅니다.
   - 못 찾으면 `--service IFoo=name` 으로 지정합니다.
3. **시험 앱**: 권한을 하나도 요청하지 않는 앱을 템플릿으로 생성합니다. 보내는 이물 객체는 해 없는 `android.graphics.Rect` 하나뿐입니다.

지원하지 않음 (skipped 에 사유 기록): 다른 Parcelable 안에 중첩돼 전달되는 후보, AIDL 로 직접 받지 않는 후보, 다른 규칙 종류(perm_guard 등).

## 조건

| 조건 | 보내는 것 | 기대 |
|---|---|---|
| Z | 잘못된 인터페이스 토큰 | 앱에 `SecurityException` (서비스·코드 확인용 대조군) |
| N | 후보 자리에 null | Rect 흔적 없음 |
| B | 후보 자리에 Rect | 타입 검사가 없으면 system_server 가 Rect 를 **먼저 만든 뒤** 형 변환에서 실패 |
| A | B 와 같은 바이트를 앱 안에서 타입 지정 읽기로 | 고친 코드라면 만들기 전에 거부 (대조군) |

system_server 의 `ClassCastException` 은 Binder 로 앱에 넘어가지 않으므로 근거는 logcat 에서 찾습니다.

## judge: 판정 기준 (결과를 보기 전에 정함)

- **confirmed (확인된 후보)**: Z 가 `SecurityException`(oneway 면 생략), B 구간에 system_server 의
  `android.graphics.Rect cannot be cast to ...`, N 구간에 Rect 흔적 없음, B 가 앱에 `BadParcelableException` 이 아님
- **fp**: B 에서 앱에 `BadParcelableException` (서버가 만들기 전에 타입 검사)
- **hold (판단 보류)**: 서비스를 못 얻음, Z 가 기대와 다름, Rect 생성 흔적 없음(필드가 범용 `Parcelable` 이면 형 변환 실패가 안 남을 수 있음),
  N 대조군 오염, 앱이 끝나지 않음

"확인된 후보" 는 권한 없는 앱이 고른 클래스를 system_server 가 만든다는 것까지입니다. 실제 영향(권한 우회 등)은 재현하지 않습니다.

## PC 실행 (run.bat)

- 처음 한 번: JDK 17, Android SDK command-line tools, `platforms;android-36`, `build-tools;36.0.0`, 에뮬레이터, Android 17(API 37) **ATD** 시스템 이미지, 필요하면 AEHD 하이퍼바이저 드라이버를 받습니다 (한 드라이브에 여유 14GB).
- 에뮬레이터는 창 없이 켜고, system_server 가 2분 동안 다시 켜지지 않는 그래픽 설정을 자동으로 고릅니다.
  - 경험: 일부 PC 에서 Google APIs 이미지는 surfaceflinger 가 `hasReadColorBufferDma` 단언으로 계속 죽어 system_server 가 재시작됨 → 기본 이미지를 ATD 로, 첫 설정을 `-gpu swiftshader_indirect -feature -GLDMA,-GLDMA2` 로 둠
- Gradle 없이 `aapt2`·`javac`·`d8`·`apksigner` 로 빌드합니다.
- 공용 PC 는 끝나고 `cleanup.bat` 로 SDK·이미지·AVD 를 지웁니다.

## 검증

- 단위 시험: `tests/test_avd_verify.py` (가짜 AIDL·Parcelable·logcat)
- 실제 확인 (2026-12-13, Android 17 sdk 37 ATD): 수동으로 만든 시험 앱으로 hold 후보 2건을 확인한 logcat 에 판정기를 돌려 같은 결론(2건 confirmed)을 냄.
  같은 두 후보에 대해 plan 이 만든 호출 바이트가 수동 시험 앱과 같은 자리에 Rect 를 넣음 (앞부분 값만 0·null 로 다름)
- 자동 실행 (2026-12-13, 같은 환경, 위치 비공개): 후보 96건 중 대상 6건 → confirmed 3, hold 3.
  confirmed 3건은 수동 확인 2건과 일치 + 정적 분석에서 hold 였던 1건이 새로 확인됨. hold 3건은 필드가 범용 Parcelable(형 변환 실패가 안 남음) 2건, 시작점 불확실 1건.
  첫 실행부터 다운로드 없이 약 7분 (설치된 SDK·이미지 재사용)
