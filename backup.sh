#!/bin/bash
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
mkdir -p ./backups
docker exec mk_nexus_postgres pg_dump -U nexus_user nexus_db > ./backups/db_backup_$TIMESTAMP.sql
# 7 days retention policy for backups
find ./backups -type f -name "*.sql" -mtime +7 -delete
echo "Backup completed: db_backup_$TIMESTAMP.sql"