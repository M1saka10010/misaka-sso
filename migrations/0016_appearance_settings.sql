CREATE TABLE appearance_settings(
  id INTEGER PRIMARY KEY CHECK(id=1),
  title TEXT NOT NULL DEFAULT '管理后台' CHECK(length(trim(title)) BETWEEN 1 AND 40)
);
INSERT INTO appearance_settings(id) VALUES(1);
