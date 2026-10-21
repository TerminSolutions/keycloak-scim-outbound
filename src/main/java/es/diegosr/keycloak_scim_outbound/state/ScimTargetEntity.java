package es.diegosr.keycloak_scim_outbound.state;

import jakarta.persistence.*;

/** Short transactional lock plus a crash-recoverable lease for each target. */
@Entity @Table(name = "SCIM_OUTBOUND_TARGET")
public class ScimTargetEntity {
    @Id @Column(name = "ID", length = 36) public String id;
    @Column(name = "LEASE_OWNER", length = 36) public String leaseOwner;
    @Column(name = "LEASE_UNTIL", nullable = false) public long leaseUntil;
    @Column(name = "RETRY_NOT_BEFORE", nullable = false) public long retryNotBefore;
    @Version @Column(name = "VERSION", nullable = false) public long version;
}
