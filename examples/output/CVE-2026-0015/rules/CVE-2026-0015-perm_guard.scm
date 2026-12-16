; perm_guard: 메서드 안 Sink 호출과 그보다 앞선 Guard 호출을 캡처한다.
; API 이름·호출 순서·수정 지점 판정은 Python matcher가 수행한다.
(method_declaration
  body: (block) @method.body) @method
(method_invocation
  name: (identifier) @call.name) @call
