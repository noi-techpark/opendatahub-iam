-- version counts the writes of a namespace; the API exposes it as the ETag so a
-- client can write only over the document it read.
alter table user_data add column if not exists version bigint not null default 1;
