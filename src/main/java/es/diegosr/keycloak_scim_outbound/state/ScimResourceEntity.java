package es.diegosr.keycloak_scim_outbound.state;

import jakarta.persistence.*;

/** Registry and coalescing outbox. No credentials and no foreign key to User/Group. */
@Entity
@Table(name = "SCIM_OUTBOUND_RESOURCE", indexes = @Index(name = "SCIM_RESOURCE_PENDING", columnList = "TARGET_ID,PENDING,NEXT_ATTEMPT"))
public class ScimResourceEntity {
    @Id @Column(name = "ID", length = 64) public String id;
    @Column(name = "TARGET_ID", length = 36, nullable = false) public String targetId;
    @Column(name = "REALM_ID", length = 36, nullable = false) public String realmId;
    @Column(name = "ENDPOINT", length = 1024, nullable = false) public String endpoint;
    @Column(name = "RESOURCE_TYPE", length = 16, nullable = false) public String type;
    @Column(name = "SOURCE_ID", length = 512, nullable = false) public String sourceId;
    @Column(name = "REMOTE_ID", length = 512) public String remoteId;
    @Column(name = "LAST_NAME", length = 1024) public String lastName;
    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.LONGVARCHAR)
    @Column(name = "DESIRED_STATE") public String desired;
    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.LONGVARCHAR)
    @Column(name = "MANAGED_MEMBERS") public String members = "[]";
    @Column(name = "DEPROVISION", nullable = false) public boolean deprovision;
    @Column(name = "PENDING", nullable = false) public boolean pending;
    @Column(name = "CREATE_UNCERTAIN", nullable = false) public boolean uncertain;
    @Column(name = "GENERATION", nullable = false) public long generation;
    @Column(name = "NEXT_ATTEMPT", nullable = false) public long nextAttempt;
    @Column(name = "ATTEMPTS", nullable = false) public int attempts;
    @Column(name = "LAST_ERROR", length = 128) public String lastError;
    @Version @Column(name = "VERSION", nullable = false) public long version;
}
