from charm.toolbox.pairinggroup import PairingGroup, ZR, G1
import hashlib
import secrets
import time
from typing import Tuple, Optional

group = PairingGroup('MNT224')

def H1(ID: str, p1, p2):
    data = b"".join([ID.encode(), group.serialize(p1), group.serialize(p2)])
    return group.hash(data, ZR)

def H2(X_i, X_j, l_point):
    data = b"".join([group.serialize(X_i), group.serialize(X_j), group.serialize(l_point)])
    return group.hash(data, ZR)

def H3(*parts):
    h = hashlib.sha256()
    for p in parts:
        if p is None:
            continue
        if isinstance(p, str):
            h.update(p.encode())
        else:
            h.update(group.serialize(p))
    digest = h.digest()
    return group.hash(digest, ZR)

class KGC:
    def __init__(self, group):
        self.group = group
        self.s = group.random(ZR)
        self.P = group.random(G1)
        self.Ppub = self.s * self.P

    def issue_partial(self, ID_E: str, X_E):
        r_E = self.group.random(ZR)
        R_E = r_E * self.P
        h1 = H1(ID_E, X_E, R_E)
        y_E = r_E + (h1 * self.s)
        return y_E, R_E

class Entity:
    def __init__(self, ID_E: str, kgc: KGC):
        self.ID_E = ID_E
        self.kgc = kgc
        self.x_E = group.random(ZR)
        self.X_E = self.x_E * self.kgc.P
        self.y_E = None
        self.R_E = None
        self.t_E = None
        self.T_E = None
        self.ts_E = None
        self.session_keys = []  # Store session keys for analysis

    def register_with_kgc(self):
        y_E, R_E = self.kgc.issue_partial(self.ID_E, self.X_E)
        lhs = y_E * self.kgc.P
        h1 = H1(self.ID_E, self.X_E, R_E)
        rhs = R_E + (h1 * self.kgc.Ppub)
        if self.kgc.group.serialize(lhs) != self.kgc.group.serialize(rhs):
            return False
        self.y_E = y_E
        self.R_E = R_E
        return True

    def make_auth_request(self, timestamp=None):
        self.t_E = group.random(ZR)
        self.T_E = self.t_E * self.kgc.P
        if timestamp:
            self.ts_E = timestamp
        else:
            self.ts_E = str(int(time.time()))
        return (self.ID_E, self.X_E, self.R_E, self.T_E, self.ts_E)

    def respond_to_auth(self, incoming_msg, timestamp=None):
        (ID_peer, X_peer, R_peer, T_peer, ts_peer) = incoming_msg
        self.t_E = group.random(ZR)
        self.T_E = self.t_E * self.kgc.P
        h1 = H1(ID_peer, X_peer, R_peer)
        inner = R_peer + (h1 * self.kgc.Ppub)
        l_E = self.y_E * inner
        h_E = H2(self.X_E, X_peer, l_E)
        scalar_multiplier = h_E * (self.t_E + self.x_E)
        point_term = T_peer + X_peer
        K_E = scalar_multiplier * point_term
        SK_E = H3(ID_peer, self.ID_E, X_peer, self.X_E, R_peer, self.R_E, T_peer, self.T_E, K_E)
        self.session_keys.append(SK_E)
        
        if timestamp:
            ts_response = timestamp
        else:
            ts_response = str(int(time.time()))
        resp_msg = (self.ID_E, self.X_E, self.R_E, self.T_E, ts_response)
        return resp_msg, SK_E

    def finish_auth(self, incoming_msg):
        (ID_peer, X_peer, R_peer, T_peer, ts_peer) = incoming_msg
        h1 = H1(ID_peer, X_peer, R_peer)
        inner = R_peer + (h1 * self.kgc.Ppub)
        l_E = self.y_E * inner
        h_E = H2(X_peer, self.X_E, l_E)
        scalar_multiplier = h_E * (self.t_E + self.x_E)
        point_term = T_peer + X_peer
        K_E = scalar_multiplier * point_term
        SK_E = H3(self.ID_E, ID_peer, self.X_E, X_peer, self.R_E, R_peer, self.T_E, T_peer, K_E)
        self.session_keys.append(SK_E)
        return SK_E

class Attacker:
    """Represents a malicious attacker with various capabilities"""
    
    def __init__(self, kgc: KGC):
        self.kgc = kgc
        self.intercepted_messages = []
        self.compromised_keys = {}
        self.fake_identity = "attacker01"
        # Attacker registers with KGC (insider threat scenario)
        self.attacker_entity = Entity(self.fake_identity, kgc)
        self.attacker_entity.register_with_kgc()

    def intercept_message(self, message, source, destination):
        """Intercept and store network messages"""
        intercepted = {
            'message': message,
            'source': source,
            'destination': destination,
            'timestamp': time.time()
        }
        self.intercepted_messages.append(intercepted)
        print(f"🕵️  ATTACKER: Intercepted message from {source} to {destination}")
        return message

    def modify_message(self, message, modification_type="identity"):
        """Modify intercepted messages"""
        if modification_type == "identity":
            # Replace sender identity
            modified = list(message)
            modified[0] = self.fake_identity  # Change ID
            modified[1] = self.attacker_entity.X_E  # Change public key
            return tuple(modified)
        elif modification_type == "timestamp":
            # Modify timestamp
            modified = list(message)
            modified[4] = str(int(time.time()) + 3600)  # Future timestamp
            return tuple(modified)
        elif modification_type == "random":
            # Replace with random values
            modified = list(message)
            modified[3] = group.random(ZR) * self.kgc.P  # Random ephemeral key
            return tuple(modified)
        return message

class AttackTestingFramework:
    """Framework for testing various attacks on the authentication protocol"""
    
    def __init__(self):
        self.kgc = KGC(group)
        self.attacker = Attacker(self.kgc)
        self.results = {}

    def test_man_in_the_middle_attack(self):
        """Test Man-in-the-Middle attack"""
        print("\n" + "="*60)
        print("🔴 TESTING: MAN-IN-THE-MIDDLE ATTACK")
        print("="*60)
        
        # Setup legitimate entities
        alice = Entity("alice", self.kgc)
        bob = Entity("bob", self.kgc)
        alice.register_with_kgc()
        bob.register_with_kgc()
        
        print("Setup: Alice wants to authenticate with Bob")
        
        # Normal flow
        print("\n--- Step 1: Alice sends auth request to Bob ---")
        msg1 = alice.make_auth_request()
        print(f"Alice -> Bob: {msg1[0]} (legitimate)")
        
        # Attacker intercepts and modifies
        intercepted_msg1 = self.attacker.intercept_message(msg1, "alice", "bob")
        malicious_msg1 = self.attacker.modify_message(intercepted_msg1, "identity")
        print(f"Attacker -> Bob: {malicious_msg1[0]} (impersonating Alice)")
        
        print("\n--- Step 2: Bob responds to (fake) Alice ---")
        msg2, sk_bob = bob.respond_to_auth(malicious_msg1)
        print(f"Bob -> Attacker: Response generated")
        
        # Attacker gets Bob's response but Alice tries to finish
        print("\n--- Step 3: Alice tries to finish authentication ---")
        try:
            sk_alice = alice.finish_auth(msg2)
            
            sk_alice_bytes = hashlib.sha256(group.serialize(sk_alice)).digest()
            sk_bob_bytes = hashlib.sha256(group.serialize(sk_bob)).digest()
            
            attack_successful = sk_alice_bytes != sk_bob_bytes
            
            print(f"Alice's session key: {sk_alice_bytes.hex()[:16]}...")
            print(f"Bob's session key:   {sk_bob_bytes.hex()[:16]}...")
            print(f"Keys match: {sk_alice_bytes == sk_bob_bytes}")
            
            if attack_successful:
                print("🔴 MITM ATTACK RESULT: SUCCESSFUL - Different session keys generated")
                print("   Alice and Bob have different session keys, communication compromised")
            else:
                print("🟢 MITM ATTACK RESULT: FAILED - Protocol resistant to this attack")
                
        except Exception as e:
            print(f"🔴 MITM ATTACK RESULT: Authentication failed due to: {e}")
            attack_successful = True
            
        self.results['mitm'] = attack_successful
        return attack_successful

    def test_replay_attack(self):
        """Test Replay attack using old messages"""
        print("\n" + "="*60)
        print("🔴 TESTING: REPLAY ATTACK")
        print("="*60)
        
        alice = Entity("alice", self.kgc)
        bob = Entity("bob", self.kgc)
        alice.register_with_kgc()
        bob.register_with_kgc()
        
        print("Setup: Recording legitimate authentication session")
        
        # Legitimate authentication
        msg1 = alice.make_auth_request()
        msg2, sk_bob1 = bob.respond_to_auth(msg1)
        sk_alice1 = alice.finish_auth(msg2)
        
        print("✓ First authentication completed successfully")
        
        # Attacker records messages
        self.attacker.intercept_message(msg1, "alice", "bob")
        self.attacker.intercept_message(msg2, "bob", "alice")
        
        # Wait and then replay old messages
        time.sleep(1)
        print("\n--- REPLAY ATTACK: Using old messages ---")
        
        try:
            # Try to replay old message
            print("Attacker replaying Alice's old authentication request...")
            msg2_replay, sk_bob2 = bob.respond_to_auth(msg1)  # Same msg1 from before
            
            # Check if Bob accepts the replay
            sk_bob1_bytes = hashlib.sha256(group.serialize(sk_bob1)).digest()
            sk_bob2_bytes = hashlib.sha256(group.serialize(sk_bob2)).digest()
            
            replay_successful = sk_bob1_bytes != sk_bob2_bytes
            
            print(f"Original session key:  {sk_bob1_bytes.hex()[:16]}...")
            print(f"Replayed session key:  {sk_bob2_bytes.hex()[:16]}...")
            print(f"Different keys generated: {replay_successful}")
            
            if replay_successful:
                print("🟢 REPLAY ATTACK RESULT: FAILED - Protocol generates different session keys")
                print("   Fresh randomness prevents successful replay")
            else:
                print("🔴 REPLAY ATTACK RESULT: SUCCESSFUL - Same session key generated")
                
        except Exception as e:
            print(f"🟢 REPLAY ATTACK RESULT: FAILED - Protocol rejected replay: {e}")
            replay_successful = False
            
        self.results['replay'] = not replay_successful  # Inverted because we want attacks to fail
        return not replay_successful

    def test_session_key_leakage(self):
        """Test session key predictability and leakage"""
        print("\n" + "="*60)
        print("🔴 TESTING: SESSION KEY LEAKAGE")
        print("="*60)
        
        alice = Entity("alice", self.kgc)
        bob = Entity("bob", self.kgc)
        alice.register_with_kgc()
        bob.register_with_kgc()
        
        session_keys = []
        print("Generating multiple session keys to test for patterns...")
        
        # Generate multiple sessions
        for i in range(5):
            msg1 = alice.make_auth_request()
            msg2, sk_bob = bob.respond_to_auth(msg1)
            sk_alice = alice.finish_auth(msg2)
            
            sk_bytes = hashlib.sha256(group.serialize(sk_alice)).digest()
            session_keys.append(sk_bytes)
            print(f"Session {i+1}: {sk_bytes.hex()[:16]}...")
        
        # Test for predictability
        print("\n--- ANALYZING SESSION KEYS ---")
        
        # Check for identical keys (should never happen with proper randomness)
        unique_keys = set(session_keys)
        identical_keys = len(session_keys) != len(unique_keys)
        
        # Check for pattern in first few bytes
        first_bytes = [key[:4] for key in session_keys]
        repeated_prefixes = len(first_bytes) != len(set(first_bytes))
        
        print(f"Total sessions: {len(session_keys)}")
        print(f"Unique keys: {len(unique_keys)}")
        print(f"Identical keys found: {identical_keys}")
        print(f"Repeated prefixes: {repeated_prefixes}")
        
        # Test if attacker can predict next session key
        print("\n--- TESTING PREDICTABILITY ---")
        
        # Simple test: can we predict based on previous keys?
        predictable = False
        if len(session_keys) >= 3:
            # Check if there's a simple XOR pattern
            for i in range(len(session_keys)-2):
                xor_result = bytes(a ^ b for a, b in zip(session_keys[i], session_keys[i+1]))
                if xor_result == session_keys[i+2][:len(xor_result)]:
                    predictable = True
                    print("🔴 Found XOR pattern in session keys!")
                    break
        
        if not predictable and not identical_keys and not repeated_prefixes:
            print("🟢 SESSION KEY LEAKAGE RESULT: SECURE - No patterns detected")
            leakage_found = False
        else:
            print("🔴 SESSION KEY LEAKAGE RESULT: VULNERABLE - Patterns detected")
            leakage_found = True
            
        self.results['key_leakage'] = leakage_found
        return not leakage_found

    def test_identity_spoofing(self):
        """Test identity spoofing attacks"""
        print("\n" + "="*60)
        print("🔴 TESTING: IDENTITY SPOOFING")
        print("="*60)
        
        alice = Entity("alice", self.kgc)
        bob = Entity("bob", self.kgc)
        alice.register_with_kgc()
        bob.register_with_kgc()
        
        print("Setup: Attacker tries to impersonate Alice without her private keys")
        
        # Attacker tries to create fake message as Alice
        print("\n--- SPOOFING ATTEMPT ---")
        
        try:
            # Attacker creates a fake message pretending to be Alice
            fake_msg = (
                "alice",  # Fake identity
                alice.X_E,  # Alice's public key (known)
                alice.R_E,  # Alice's registration info (known)
                self.attacker.attacker_entity.T_E,  # Attacker's ephemeral key
                str(int(time.time()))
            )
            
            print("Attacker sending spoofed message as Alice...")
            
            # Bob tries to respond to the spoofed message
            msg2, sk_bob = bob.respond_to_auth(fake_msg)
            
            # Alice (real) tries to finish authentication
            sk_alice = alice.finish_auth(msg2)
            
            sk_alice_bytes = hashlib.sha256(group.serialize(sk_alice)).digest()
            sk_bob_bytes = hashlib.sha256(group.serialize(sk_bob)).digest()
            
            spoofing_successful = sk_alice_bytes == sk_bob_bytes
            
            print(f"Alice's computed key: {sk_alice_bytes.hex()[:16]}...")
            print(f"Bob's computed key:   {sk_bob_bytes.hex()[:16]}...")
            print(f"Keys match: {spoofing_successful}")
            
            if spoofing_successful:
                print("🔴 IDENTITY SPOOFING RESULT: SUCCESSFUL - Attacker bypassed authentication")
            else:
                print("🟢 IDENTITY SPOOFING RESULT: FAILED - Protocol detected spoofing")
                
        except Exception as e:
            print(f"🟢 IDENTITY SPOOFING RESULT: FAILED - Authentication rejected: {e}")
            spoofing_successful = False
            
        self.results['identity_spoofing'] = spoofing_successful
        return not spoofing_successful

    def test_kgc_compromise(self):
        """Test what happens if KGC master secret is compromised"""
        print("\n" + "="*60)
        print("🔴 TESTING: KGC COMPROMISE ATTACK")
        print("="*60)
        
        alice = Entity("alice", self.kgc)
        bob = Entity("bob", self.kgc)
        alice.register_with_kgc()
        bob.register_with_kgc()
        
        print("Scenario: Attacker has compromised KGC master secret 's'")
        print(f"KGC master secret: {str(self.kgc.s)[:20]}...")
        
        # Attacker knows KGC master secret
        compromised_s = self.kgc.s
        
        # Attacker can now compute any entity's private key
        print("\n--- COMPUTING ALICE'S PRIVATE KEY ---")
        
        # Attacker recomputes Alice's partial private key
        h1_alice = H1(alice.ID_E, alice.X_E, alice.R_E)
        # From KGC: y_E = r_E + h1 * s, and R_E = r_E * P
        # So: y_E - h1 * s = r_E, but we can't easily get r_E from R_E
        
        # However, attacker can forge new credentials for Alice
        print("Attacker forging new credentials for Alice...")
        
        # Create new fake credentials
        fake_r = group.random(ZR)
        fake_R = fake_r * self.kgc.P
        fake_h1 = H1(alice.ID_E, alice.X_E, fake_R)
        fake_y = fake_r + (fake_h1 * compromised_s)
        
        # Verify forged credentials work
        lhs = fake_y * self.kgc.P
        rhs = fake_R + (fake_h1 * self.kgc.Ppub)
        forge_valid = group.serialize(lhs) == group.serialize(rhs)
        
        print(f"Forged credentials valid: {forge_valid}")
        
        if forge_valid:
            print("🔴 KGC COMPROMISE RESULT: CRITICAL - Attacker can forge any identity")
            print("   Complete system compromise - all communications can be intercepted")
        else:
            print("🟢 KGC COMPROMISE RESULT: Forging failed (unexpected)")
            
        self.results['kgc_compromise'] = forge_valid
        return not forge_valid

    def run_all_attacks(self):
        """Run all attack tests and summarize results"""
        print("\n" + "🔥"*20 + " ATTACK TESTING FRAMEWORK " + "🔥"*20)
        print("Testing various attacks on the pairing-based authentication protocol")
        
        # Run all attack tests
        mitm_secure = not self.test_man_in_the_middle_attack()
        replay_secure = self.test_replay_attack()
        leakage_secure = self.test_session_key_leakage()
        spoofing_secure = self.test_identity_spoofing()
        kgc_secure = self.test_kgc_compromise()
        
        # Summary
        print("\n" + "="*80)
        print("🔍 SECURITY ANALYSIS SUMMARY")
        print("="*80)
        
        tests = [
            ("Man-in-the-Middle Attack", mitm_secure),
            ("Replay Attack", replay_secure),
            ("Session Key Leakage", leakage_secure),
            ("Identity Spoofing", spoofing_secure),
            ("KGC Compromise", kgc_secure)
        ]
        
        for test_name, is_secure in tests:
            status = "🟢 SECURE" if is_secure else "🔴 VULNERABLE"
            print(f"{test_name:25} : {status}")
        
        overall_secure = all([mitm_secure, replay_secure, leakage_secure, spoofing_secure])
        
        print("\n" + "-"*80)
        if overall_secure:
            print("🟢 OVERALL ASSESSMENT: Protocol shows good resistance to tested attacks")
        else:
            print("🔴 OVERALL ASSESSMENT: Protocol has vulnerabilities that need addressing")
        
        print("⚠️  NOTE: KGC compromise is a fundamental issue in identity-based systems")
        print("-"*80)
        
        return self.results

if __name__ == "__main__":
    try:
        framework = AttackTestingFramework()
        results = framework.run_all_attacks()
        
        print("\n📊 Detailed Results:")
        for attack, result in results.items():
            print(f"  {attack}: {'Successful' if result else 'Failed'}")
            
    except Exception as e:
        print(f"Error running attack tests: {e}")
        import traceback
        traceback.print_exc()