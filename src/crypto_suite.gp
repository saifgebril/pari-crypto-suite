ESC = Strchr(27);
c_cyan   = Str(ESC, "[1;36m");
c_green  = Str(ESC, "[1;32m");
c_red    = Str(ESC, "[1;31m");
c_yellow = Str(ESC, "[1;33m");
c_blue   = Str(ESC, "[1;34m");
c_reset  = Str(ESC, "[0m");
sep      = "------------------------------------------------------------";


/* ==========================================================
              INITIAL SETUP & HASH CONVERSION
   ========================================================== */
   
/*
   GENERAL IDEA:
   Read the hexadecimal hash of the student image.
   Convert that text into one massive number 'm'.
   This 'm' will be the message we encrypt in later steps.
*/   

/* reads the content of the (hash_data.txt) which stores the hash 
stores the hash in the variable */
lines = readstr("data/hash_data.txt");
H_img_str = lines[1]; 

print(Str("\n", c_cyan, "=== INITIAL SETUP & HASH CONVERSION ===", c_reset));
print(sep);
print(Str(c_yellow, "Hex Hash:  ", c_reset, H_img_str));

/* converts each hex character of the hash into its numeric value (0-15) */
/* Vecsmall turns characters into ASCII codes; handles both a-f and A-F */
v_ascii = Vecsmall(H_img_str);
digits_list = vector(#v_ascii, i, if(v_ascii[i] >= 97, v_ascii[i]-87, if(v_ascii[i] >= 65, v_ascii[i]-55, v_ascii[i]-48)));

/* converts the vector to large integer 'm' */
m = fromdigits(digits_list, 16);

print(Str(c_yellow, "Integer m: ", c_reset));
print(m);


p_demo = 1000000007;
/* reduces m by m mod p_demo until finished 
   then graps the reminder and saves it as normal number */
m_reduced_demo = lift(Mod(m, p_demo));

print(Str(c_blue, "\n Modulus Reduction Demo (m mod p_demo):", c_reset));
print(" p_demo: ", p_demo);
print(" Result: ", m_reduced_demo);
print(sep);


/* ==========================================================
                DIFFIE-HELLMAN KEY EXCHANGE
   ========================================================== */
   
/*
   GENERAL IDEA:
   Two people, Alice and Bob, want to agree on a secret password over the internet.
   They mix their private (keys) with a public (generator g) 
   and swap the results. The math ensures they both end up with the exact 
   same secret number at the end.
*/   

print(Str("\n", c_cyan, "=== DIFFIE-HELLMAN KEY EXCHANGE ===", c_reset));
print("Parameter: Generating 256-bit Safe Prime p...");

gettime(); 

/* Generate large safe prime p and generator g */
q = randomprime(2^255);
p = 2*q + 1;
while(!isprime(p), q = nextprime(q+1); p = 2*q + 1);
g = znprimroot(p);


time_dh = gettime(); 

print(Str(c_yellow, "Safe Prime p: ", c_reset));
print(p);
print(Str(c_yellow, "Generator g:  ", c_reset, g));
print(Str(c_red, "Time taken: ", time_dh, " ms", c_reset));
print(sep);



/*
each of alice and bob generated there private and public key 
priv key : picks a random number 'a' 
pub key : calculated A = g^a mod p
same goes for bob

each send the other there public key (A,B) then the other use it to calculate the 
secret key (alice : S = B^a mod p) same for bob 
*/

alice_priv = 1 + random(p-2); /* private key in [1, p-2], never 0 */
alice_pub  = lift(Mod(g, p)^alice_priv);


bob_priv = 1 + random(p-2);
bob_pub  = lift(Mod(g, p)^bob_priv);


sec_Alice = lift(Mod(bob_pub, p)^alice_priv);
sec_Bob   = lift(Mod(alice_pub, p)^bob_priv);

print(Str(c_yellow, "Alice Secret: ", c_reset));
print(sec_Alice);
print(Str(c_yellow, "Bob Secret:   ", c_reset));
print(sec_Bob);


{
  if(sec_Alice == sec_Bob,
      print(Str(c_green, "✔ STATUS: DH Shared Secret Matches", c_reset)),
      print(Str(c_red, "✖ STATUS: Failure", c_reset))
  );
}


/* ==========================================================
           ELGAMAL ENCRYPTION (FINITE FIELD)
   ========================================================== */
   
/*
   GENERAL IDEA:
   Encryption: We hide the message 'm' by multiplying it with a shared secret mask.
   Decryption: We remove the mask using the private key inverse.
   Signature: We use math to "sign" the message, proving it came from us.
*/   

print(Str("\n", c_cyan, "=== ELGAMAL ENCRYPTION (FINITE FIELD) ===", c_reset));

/* Reduce the message m mod p */
m_msg = lift(Mod(m, p));
print(Str(c_yellow, "Reduced Message (m < p): ", c_reset));
print(m_msg);

gettime(); 

/* --- Encryption --- */
/* keys generation (priv,pub) */
x = 1 + random(p-2);
y = lift(Mod(g, p)^x);

/* 
Encryption well be done by this formula : c1 = g^k, c2 = m * y^k 
key was randomly generated used only once for this specific message   
*/
k = random(p-1);
while(k == 0, k = random(p-1));

c1 = lift(Mod(g, p)^k);
c2 = lift(Mod(m_msg, p) * Mod(y, p)^k); 


/* Decryption well be done by this formula : m = c2 * (c1^x)^-1 */
inv_s = lift(Mod(c1, p)^(-x));
decrypted = lift(Mod(c2, p) * Mod(inv_s, p));


/* --- Digital Signature --- */
/* Ensure k is coprime to p-1 */
k_sig = random(p-1);
while(gcd(k_sig, p-1) != 1, k_sig = random(p-1));

/* Signature: r = g^k, s = (m - xr)k^-1 */
r = lift(Mod(g, p)^k_sig);
k_inv = lift(Mod(k_sig, p-1)^(-1));
s = lift(Mod((m_msg - x*r) * k_inv, p-1));

time_field = gettime();

print(Str(c_red, "Finite Field Ops Time: ", time_field, " ms", c_reset));
print(Str(c_yellow, "Signature (r, s): ", c_reset));
print("r: ", r);
print("s: ", s);


{
  if(decrypted == m_msg, print(Str(c_green, "✔ STATUS: Decryption Verified", c_reset)));
}

/* g^m = y^r . r^s  must be true */
val_lhs = lift(Mod(g, p)^m_msg);
val_rhs = lift(Mod(y, p)^r * Mod(r, p)^s); 

{
  if(val_lhs == val_rhs, print(Str(c_green, "✔ STATUS: Signature Valid", c_reset)));
}


/* ==========================================================
            ELGAMAL OVER ELLIPTIC CURVE (ECDSA)
   ========================================================== */
 
/*
   GENERAL IDEA:
   Same concept as the one before, but instead of using plain numbers, we use 
   Points (x, y) on a curve (secp256k1).
   Mapping: Convert integer 'm' into a Point on the curve.
   ECDSA: A standard algorithm used by Bitcoin to sign messages.
*/ 

print(Str("\n", c_cyan, "=== ELLIPTIC CURVE CRYPTOGRAPHY ===", c_reset));

gettime();

/* Standard secp256k1 Constants */
/* this defines the finite field size */
p_curve = 115792089237316195423570985008687907853269984665640564039457584007908834671663;
/* group order which tells us how many points exist */
n_order = 115792089237316195423570985008687907852837564279074904382605163141518161494337;

/* Curve Equation: y^2 = x^3 + 7 */
/* initalizes the curve over field p with b = 7 */
E = ellinit([0, 0, 0, 0, 7], p_curve);
/* base point g (generator) coordinates (x,y) */
G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8];

print("Curve: y^2 = x^3 + 7 (secp256k1)");

/* Map m to Point P_m  */
/* trying to find a point where x-coordinate close to m  */
x_try = m % p_curve;
found = 0;
P_m = [0,0];

{
/* calculates RHS = x^3 + 7 to check if its valid */
  while(found == 0,rhs = (x_try^3 + 7) % p_curve;
  /* 
  chick if y coordinates exits for this x  
  (for a point to exist it must have a squareroot) 
  if its squarroot isnt found we calculate its squareroot and save them in P_m
  */
    if(issquare (Mod(rhs, p_curve)),
        y_try = lift(sqrt(Mod(rhs, p_curve)));
        P_m = [x_try, y_try];
        found = 1,
        x_try = x_try + 1
    );
  );
}


d_ecc = 1 + random(n_order-1); /* Private, never 0 */
Q_ecc = ellmul(E, G, d_ecc); /* Public */

/*generate a random key k fro encryption
calculates c1 = k*G , c2 = p_m + k*Q */
k_ecc = 1 + random(n_order-1);
C1_ecc = ellmul(E, G, k_ecc);
C2_ecc = elladd(E, P_m, ellmul(E, Q_ecc, k_ecc));


/* calculates the shared point S = d * c1 
since decryption requires subtraction you negate the point (x,y) -> (x,-y)
then decrypt the message
*/
dC1 = ellmul(E, C1_ecc, d_ecc);
neg_dC1 = ellneg(E, dC1);
P_prime = elladd(E, C2_ecc, neg_dC1);

time_ecc = gettime();
print(Str(c_red, "Elliptic Curve Ops Time: ", time_ecc, " ms", c_reset));

{
  if(P_prime == P_m, print(Str(c_green, "✔ STATUS: EC Decryption Verified", c_reset)));
}


/* generates a random point R. it component r is the x-coordinate  */
k_ecdsa = 1 + random(n_order-1);
R_point = ellmul(E, G, k_ecdsa);
r_sig = lift(R_point[1]) % n_order;

{
  while(r_sig == 0,
    k_ecdsa = 1 + random(n_order-1);
    R_point = ellmul(E, G, k_ecdsa);
    r_sig = lift(R_point[1]) % n_order;
  );
}

/* calculates the modular inverse of k */
k_inv_ecdsa = lift(Mod(k_ecdsa, n_order)^(-1));
/* calculates s = k^-1 * (hash + d*r) */
s_sig = lift(Mod((m + d_ecc * r_sig) * k_inv_ecdsa, n_order));

{
  while(s_sig == 0,
    k_ecdsa = 1 + random(n_order-1);
    R_point = ellmul(E, G, k_ecdsa);
    r_sig = lift(R_point[1]) % n_order;
    k_inv_ecdsa = lift(Mod(k_ecdsa, n_order)^(-1));
    s_sig = lift(Mod((m + d_ecc * r_sig) * k_inv_ecdsa, n_order));
  );
}

print(Str(c_yellow, "ECDSA Signature (r, s): ", c_reset));
print("r: ", r_sig);
print("s: ", s_sig);

/* ECDSA Verification */
w = lift(Mod(s_sig, n_order)^(-1));
u1 = (m * w) % n_order;
u2 = (r_sig * w) % n_order;
Check_Point = elladd(E, ellmul(E, G, u1), ellmul(E, Q_ecc, u2));

{
  if((lift(Check_Point[1]) % n_order) == r_sig, print(Str(c_green, "✔ STATUS: ECDSA Verified", c_reset)));
}


/* ==========================================================
              PEDERSEN THRESHOLD SIGNATURE 
   ========================================================== */

print(Str("\n", c_cyan, "=== PEDERSEN THRESHOLD SIGNATURE ===", c_reset));

gettime(); 

/* Generate parameters for a cyclic group of order q */
q = randomprime(2^256);
p_safe = 2*q + 1;

/* Ensure p_safe is a prime to create a valid field Z_p */
{
  while(!isprime(p_safe), 
      q = nextprime(q+1); 
      p_safe = 2*q+1
  );
}
/* g_ped must generate the subgroup of prime order q, because all exponent
   arithmetic below is done mod q. A primitive root has order 2q, which made
   verification fail about half the time; squaring it gives order q. */
g_ped = lift(Mod(znprimroot(p_safe), p_safe)^2);

print(Str(c_yellow, "Group Order q: ", c_reset));
print(q);

/* Dealer Phase: Secret Polynomial f(x) = a + a1*x  */
/* Generate secret 'a' and coefficient 'a1' for f(x) */
secret_a = random(q); 
a1 = random(q);

/* Share Distribution for all players: s_i = f(i) */
s1 = (secret_a + a1 * 1) % q;
s2 = (secret_a + a1 * 2) % q;
s3 = (secret_a + a1 * 3) % q;

/* Public Commitments */
C0 = lift(Mod(g_ped, p_safe)^secret_a);
C1 = lift(Mod(g_ped, p_safe)^a1); 

print("Shares distributed to Players 1, 2, 3.");
print("Public Commitments C0 & C1 generated.");

/* Feldman VSS: each player checks its share against the public commitments,
   g^s_i == C0 * C1^i, without learning the secret itself */
{
  shares_ok = 1;
  share_list = [s1, s2, s3];
  for(i = 1, 3,
    if(lift(Mod(g_ped, p_safe)^share_list[i]) != lift(Mod(C0, p_safe) * Mod(C1, p_safe)^i),
      shares_ok = 0
    )
  );
  if(shares_ok,
      print(Str(c_green, "✔ STATUS: All 3 shares verified (Feldman VSS)", c_reset)),
      print(Str(c_red, "✖ STATUS: Share verification failed", c_reset))
  );
}

/*Generation of partial signatures : p_i = s_i * H(m) */
/* Reduce hash m modulo q for scalar multiplication */
Hm = m % q;
p1_sig = (s1 * Hm) % q;
p2_sig = (s2 * Hm) % q;

/* Calculate Lagrange coefficients for players 1 and 2 at x=0 */
L1 = (0 - 2) * lift(Mod(1 - 2, q)^(-1)) % q;
L2 = (0 - 1) * lift(Mod(2 - 1, q)^(-1)) % q;

/* Aggregate partial signatures into Final Signature S */
S_agg = (p1_sig * L1 + p2_sig * L2) % q;

time_ped = gettime();

print(Str(c_yellow, "Aggregated Signature S: ", c_reset));
print(S_agg);

/*Check if g^S matches C0^H(m) */
verify_lhs = lift(Mod(g_ped, p_safe)^S_agg);
verify_rhs = lift(Mod(C0, p_safe)^Hm);

{
  if(verify_lhs == verify_rhs,
      print(Str(c_green, "✔ STATUS: Threshold Signature Verified", c_reset)),
      print(Str(c_red, "✖ STATUS: Threshold Signature Failed", c_reset))
  );
}

/* SECURITY NOTE: in this simplified finite-field version, S = a * H(m) mod q
   and H(m) is public, so anyone holding one signature recovers the group's
   secret key: a = S * H(m)^-1 mod q. The original scheme is only safe when
   H(m) is a group element and verification uses a pairing (BLS-style). */
recovered_a = lift(Mod(S_agg, q) * Mod(Hm, q)^(-1));
{
  if(recovered_a == secret_a,
      print(Str(c_yellow, "⚠ WARNING: Secret key recovered from one signature (see README)", c_reset))
  );
}

print("\n=======================================");
print(Str(c_cyan, "We are Done.", c_reset));
print("=======================================");
