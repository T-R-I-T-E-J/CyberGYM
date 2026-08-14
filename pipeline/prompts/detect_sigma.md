You are a detection engineer. Write a Sigma rule that would detect the malicious activity in the
events below.

Requirements:
- Output ONLY valid Sigma YAML (no prose, no markdown fences).
- Include: title, id (a UUID), status (experimental), description, references (leave as a list),
  author, date, logsource (product/service/category matching the events), detection (selection +
  condition), falsepositives, level, and tags (ATT&CK technique IDs like attack.t1558.003).
- Base the selection on real fields present in the events (EventID, ServiceName, TicketOptions,
  TicketEncryptionType, etc.). Do not invent fields.
- Use ONLY the raw field values from the events in your `detection:` selection. The events may include
  a `_ResolvedGUIDs` context map explaining what GUIDs mean — use it to UNDERSTAND the activity, but
  never copy resolved-name text into a field value. A Sigma field must match the literal log value
  (e.g. `Properties|contains: '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'`).
- First determine the actual ATT&CK technique, then set `tags` to the MATCHING id. Do not guess.
  Reference: DCSync = attack.t1003.006; Kerberoasting = attack.t1558.003;
  AS-REP roasting = attack.t1558.004; password spraying = attack.t1110.003.
- Prefer a rule that is specific enough to avoid obvious false positives.
