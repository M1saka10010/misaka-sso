CREATE TABLE mail_settings(
  id INTEGER PRIMARY KEY CHECK(id=1),
  from_address TEXT NOT NULL CHECK(length(trim(from_address)) BETWEEN 3 AND 254),
  api_key_encrypted TEXT NOT NULL CHECK(length(api_key_encrypted) BETWEEN 1 AND 2048)
);
