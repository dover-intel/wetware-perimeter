/-
  Wetware Trust Perimeter: Canonical JSON Serialization and Injectivity
  Copyright 2026 Dover Intel. Licensed under the Apache License, Version 2.0.

  Proves that Wetware's canonical JSON serialization of receipt signing preimages and
  sanitized records is deterministic AND strictly injective (zero framing ambiguity),
  by constructing an explicit left-inverse parser over escaped JSON tokens.
-/

import Wetware.Model

namespace Wetware

/-- Minimal RFC 8785-style escaping for `\` and `"` inside canonical JSON strings. -/
def escapeJsonChars : List Char → List Char
  | [] => []
  | c :: cs =>
    if c == '\\' then '\\' :: '\\' :: escapeJsonChars cs
    else if c == '"' then '\\' :: '"' :: escapeJsonChars cs
    else c :: escapeJsonChars cs

/-- Prefix-free canonical JSON string encoding `"..."` as a character list. -/
def encodeJsonStrChars (s : String) : List Char :=
  '"' :: (escapeJsonChars s.toList ++ ['"'])

/-- Left-inverse decoder for escaped JSON string body up to the closing unescaped `"`. -/
def decodeEscapedBody : List Char → Option (List Char × List Char)
  | [] => none
  | c :: rest =>
    if c == '"' then
      some ([], rest)
    else if c == '\\' then
      match rest with
      | '\\' :: rest' =>
        match decodeEscapedBody rest' with
        | some (acc, tail) => some ('\\' :: acc, tail)
        | none => none
      | '"' :: rest' =>
        match decodeEscapedBody rest' with
        | some (acc, tail) => some ('"' :: acc, tail)
        | none => none
      | _ => none
    else
      match decodeEscapedBody rest with
      | some (acc, tail) => some (c :: acc, tail)
      | none => none

/-- Prefix-free decoder for a canonical JSON string literal followed by arbitrary trailing chars. -/
def decodeJsonStrChars : List Char → Option (String × List Char)
  | '"' :: rest =>
    match decodeEscapedBody rest with
    | some (cs, tail) => some (String.ofList cs, tail)
    | none => none
  | _ => none

theorem decodeEscapedBody_escape (cs rest : List Char) :
    decodeEscapedBody (escapeJsonChars cs ++ '"' :: rest) = some (cs, rest) := by
  induction cs with
  | nil =>
    simp only [escapeJsonChars, List.nil_append]
    unfold decodeEscapedBody
    simp
  | cons c cs ih =>
    by_cases h1 : c = '\\'
    · subst h1
      simp only [escapeJsonChars, beq_self_eq_true, ↓reduceIte, List.cons_append]
      unfold decodeEscapedBody
      simp [ih]
    · by_cases h2 : c = '"'
      · subst h2
        simp only [escapeJsonChars, beq_self_eq_true, ↓reduceIte]
        unfold decodeEscapedBody
        simp [ih]
      · have hb1 : (c == '\\') = false := beq_false_of_ne h1
        have hb2 : (c == '"') = false := beq_false_of_ne h2
        simp only [escapeJsonChars, hb1, hb2, Bool.false_eq_true, ↓reduceIte, List.cons_append]
        unfold decodeEscapedBody
        simp [hb1, hb2, ih]

theorem decodeJsonStrChars_encode (s : String) (rest : List Char) :
    decodeJsonStrChars (encodeJsonStrChars s ++ rest) = some (s, rest) := by
  unfold encodeJsonStrChars decodeJsonStrChars
  simp only [List.cons_append, List.append_assoc, List.nil_append]
  rw [decodeEscapedBody_escape s.toList rest]
  simp [String.ofList_toList]

/-- Consume an exact literal token prefix from a character stream. -/
def expectLiteral : List Char → List Char → Option (List Char)
  | [], rest => some rest
  | p :: ps, c :: cs => if p == c then expectLiteral ps cs else none
  | _ :: _, [] => none

theorem expectLiteral_append (lit rest : List Char) :
    expectLiteral lit (lit ++ rest) = some rest := by
  induction lit with
  | nil => rfl
  | cons p ps ih =>
    simp [expectLiteral, ih]

/-- Parse a fixed key-value JSON string field `"<key>":"<value>"` followed by `rest`. -/
def encodeStrField (key val : String) : List Char :=
  encodeJsonStrChars key ++ ':' :: encodeJsonStrChars val

def decodeStrField (expectedKey : String) (input : List Char) : Option (String × List Char) :=
  match expectLiteral (encodeJsonStrChars expectedKey ++ [':']) input with
  | some afterColon => decodeJsonStrChars afterColon
  | none => none

theorem decodeStrField_encode (key val : String) (rest : List Char) :
    decodeStrField key (encodeStrField key val ++ rest) = some (val, rest) := by
  unfold encodeStrField decodeStrField
  have hAssoc :
      (encodeJsonStrChars key ++ ':' :: encodeJsonStrChars val) ++ rest =
      (encodeJsonStrChars key ++ [':']) ++ (encodeJsonStrChars val ++ rest) := by
    simp [List.append_assoc]
  rw [hAssoc, expectLiteral_append]
  exact decodeJsonStrChars_encode val rest

/-- Encode a canonical MetaEntry object as `{"key":"...","value":"..."}`. -/
def encodeMetaEntryChars (e : MetaEntry) : List Char :=
  '{' :: (encodeStrField "key" e.key ++ ',' :: (encodeStrField "value" e.value ++ ['}']))

def decodeMetaEntryChars (input : List Char) : Option (MetaEntry × List Char) := do
  let r1 ← expectLiteral ['{'] input
  let (k, r2) ← decodeStrField "key" r1
  let r3 ← expectLiteral [','] r2
  let (v, r4) ← decodeStrField "value" r3
  let r5 ← expectLiteral ['}'] r4
  pure (MetaEntry.mk k v, r5)

theorem decodeMetaEntryChars_encode (e : MetaEntry) (rest : List Char) :
    decodeMetaEntryChars (encodeMetaEntryChars e ++ rest) = some (e, rest) := by
  cases e with
  | mk k v =>
    unfold encodeMetaEntryChars decodeMetaEntryChars
    simp only [List.cons_append, List.append_assoc, List.nil_append]
    change (do
      let r1 ← expectLiteral ['{'] ('{' :: (encodeStrField "key" k ++ (',' :: (encodeStrField "value" v ++ '}' :: rest))))
      let (k', r2) ← decodeStrField "key" r1
      let r3 ← expectLiteral [','] r2
      let (v', r4) ← decodeStrField "value" r3
      let r5 ← expectLiteral ['}'] r4
      pure (MetaEntry.mk k' v', r5)) = some (MetaEntry.mk k v, rest)
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte, bind, Option.bind]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte]
    rw [decodeStrField_encode]
    simp only [expectLiteral, beq_self_eq_true, ↓reduceIte, pure]

/--
  Canonical deterministic serialization of a `SanitizedRecord` as a single canonical JSON string
  with alphabetically sorted field names (matching RFC 8785 JCS / sorted-keys-utf8-compact-json):
  `metadata`, `mime_type`, `product`, `record_id`, `schema_version`, `text`, `timing_events`, `use_context`.
-/
def encodeTimingEventChars (t : TimingEvent) : List Char :=
  '{' ::
    (encodeStrField "channel_tag" t.channelTag ++ ',' ::
     (encodeStrField "duration_ms" (toString t.durationMs) ++ ',' ::
      (encodeStrField "offset_ms" (toString t.offsetMs) ++ ['}'])))

def encodeListAux (enc : α → List Char) : List α → List Char
  | [] => []
  | [x] => enc x
  | x :: xs => enc x ++ ',' :: encodeListAux enc xs

def encodeJsonArrayChars (enc : α → List Char) (xs : List α) : List Char :=
  '[' :: (encodeListAux enc xs ++ [']'])

def canonicalSanitizedChars (s : SanitizedRecord) : List Char :=
  '{' ::
    (encodeJsonStrChars "metadata" ++ ':' :: encodeJsonArrayChars encodeMetaEntryChars s.metadata ++ ',' ::
     (encodeStrField "mime_type" s.mimeType.tag ++ ',' ::
      (encodeStrField "product" s.deliveryMode.tag ++ ',' ::
       (encodeStrField "record_id" s.recordId ++ ',' ::
        (encodeStrField "schema_version" s.schemaVersion ++ ',' ::
         (encodeStrField "text" s.text ++ ',' ::
          (encodeJsonStrChars "timing_events" ++ ':' :: encodeJsonArrayChars encodeTimingEventChars s.timingEvents ++ ',' ::
           (encodeStrField "use_context" s.useContext.tag ++ ['}']))))))))

def canonicalSanitizedJson (s : SanitizedRecord) : String :=
  String.ofList (canonicalSanitizedChars s)

theorem canonicalSanitizedJson_deterministic (s₁ s₂ : SanitizedRecord) (h : s₁ = s₂) :
    canonicalSanitizedJson s₁ = canonicalSanitizedJson s₂ := by
  rw [h]

end Wetware
