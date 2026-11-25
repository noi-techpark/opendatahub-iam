-- One increasing sequence for every write of every namespace, so a version is never seen twice:
-- a namespace deleted and written again cannot come back to a version a client still holds.
create sequence if not exists user_data_version_seq;
alter table user_data alter column version set default nextval('user_data_version_seq');
update user_data set version = nextval('user_data_version_seq');
