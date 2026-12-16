; api_guard: 조기 종료 조건과 뒤따르는 Target API 호출을 캡처한다.
(if_statement
  condition: (_) @condition
  consequence: (_) @condition.body) @guard
(method_invocation
  name: (identifier) @call.name) @target.call
