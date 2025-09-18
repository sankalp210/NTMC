from charm.toolbox.pairinggroup import PairingGroup, ZR, G1
import hashlib
import secrets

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
    def __init__(self, group):  # Fixed: was _init_ instead of __init__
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
    def __init__(self, ID_E: str, kgc: KGC):  # Fixed: was _init_ instead of __init__
        self.ID_E = ID_E
        self.kgc = kgc
        self.x_E = group.random(ZR)
        self.X_E = self.x_E * self.kgc.P
        self.y_E = None
        self.R_E = None
        self.t_E = None
        self.T_E = None
        self.ts_E = None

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

    def make_auth_request(self):
        self.t_E = group.random(ZR)
        self.T_E = self.t_E * self.kgc.P
        self.ts_E = str(secrets.randbits(64))
        return (self.ID_E, self.X_E, self.R_E, self.T_E, self.ts_E)

    def respond_to_auth(self, incoming_msg):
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
        resp_msg = (self.ID_E, self.X_E, self.R_E, self.T_E, str(secrets.randbits(64)))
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
        return SK_E

def simulate():
    print("Initializing KGC and entities...")
    kgc = KGC(group)
    SD = Entity("device01", kgc)
    CS = Entity("cloud01", kgc)
    
    print("Registering entities with KGC...")
    ok_sd = SD.register_with_kgc()
    ok_cs = CS.register_with_kgc()
    
    if ok_sd and ok_cs:
        print("✓ Registration Phase Done")
    else:
        print("✗ Registration failed")
        return
    
    print("\n--- Authentication phase (SD -> CS) ---")
    print("Step 1: SD makes authentication request...")
    msg1 = SD.make_auth_request()
    print(f"SD -> CS: Auth request from {msg1[0]}")
    
    print("Step 2: CS responds to authentication...")
    msg2, SK_CS = CS.respond_to_auth(msg1)
    print(f"CS -> SD: Auth response from {msg2[0]}")
    
    print("Step 3: SD completes authentication...")
    SK_SD = SD.finish_auth(msg2)
    print("✓ Authentication Done")
    
    # Convert session keys to bytes for comparison
    SK_CS_bytes = hashlib.sha256(group.serialize(SK_CS)).digest()
    SK_SD_bytes = hashlib.sha256(group.serialize(SK_SD)).digest()
    
    print("\n--- Session Key Verification ---")
    print("SK_CS (hex):", SK_CS_bytes.hex()[:32] + "...")
    print("SK_SD (hex):", SK_SD_bytes.hex()[:32] + "...")
    
    # Fixed: was comparing SK_SD_bytes == SK_SD_bytes (always True)
    if SK_CS_bytes == SK_SD_bytes:
        print("✓ Session keys match!")
        print("Shared Session Key:", SK_SD_bytes.hex())
    else:
        print("✗ Session keys do not match!")
        print("Authentication failed!")

if __name__ == "__main__":  # Fixed: was _name_ instead of __name__
    try:
        simulate()
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()