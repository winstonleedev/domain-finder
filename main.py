import dns.resolver
import string
import concurrent.futures
import time
import whois  # pip install python-whois

# --- CONFIGURATION ---
TLDS = ['com', 'net', 'org', 'app', 'dev', 'io', 'ai', 'co', 'cc', 'biz']
CHARS = string.ascii_lowercase + string.digits  # a-z and 0-9
LENGTH = 3
MAX_WORKERS = 5  # Low concurrency to prevent WHOIS IP Bans
OUTPUT_FILE = "verified_domains.txt"
DNS_SERVER = "8.8.8.8"

def get_resolver():
    """Configures a resolver to use Google DNS."""
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [DNS_SERVER]
    resolver.timeout = 2
    resolver.lifetime = 2
    return resolver

def verify_with_whois(domain):
    """
    Performs a WHOIS lookup to confirm availability.
    Returns: (is_available, message)
    """
    # SLEEP IS CRITICAL: WHOIS servers will ban you if you query too fast.
    time.sleep(2) 
    
    try:
        # Perform the lookup
        w = whois.whois(domain)
        
        # Logic: If 'creation_date' exists, the domain is definitely registered.
        # Note: Some WHOIS entries return a list of dates, some return a single datetime object.
        if w.creation_date:
            return False, f"TAKEN (Registered: {w.creation_date})"
        
        # If we get a result but no creation date, it's ambiguous, but usually taken.
        # However, some TLDs return nothing in the object if available.
        if w.domain_name:
            return False, "TAKEN (Whois record exists)"
            
        # If we reached here without data, it might be available
        return True, "AVAILABLE (Whois Empty)"

    except Exception as e:
        # python-whois raises an error if the domain is not found or pattern doesn't match.
        # For our purposes, an error often means "No Record Found" -> Available.
        error_str = str(e).lower()
        if "no match" in error_str or "not found" in error_str:
             return True, "AVAILABLE (Whois: No Match)"
        
        # If it's a socket error or timeout, we are unsure.
        return False, f"ERROR (Whois Failed: {e})"

def process_domain(domain_name):
    """
    Step 1: DNS Check (Fast)
    Step 2: WHOIS Check (Slow, Definitive)
    """
    resolver = get_resolver()
    
    # --- Step 1: DNS Filter ---
    try:
        resolver.resolve(domain_name, 'A')
        # If resolves, it's taken. We SKIP WHOIS to save API limits.
        return None 
    except dns.resolver.NXDOMAIN:
        # DNS failed, so it MIGHT be free. Now we check WHOIS.
        pass 
    except Exception:
        # Any other DNS error (timeout), we skip to be safe.
        return None

    # --- Step 2: WHOIS Confirmation ---
    print(f"--> Deep checking candidate: {domain_name}...")
    is_available, message = verify_with_whois(domain_name)
    
    if is_available:
        return (domain_name, message)
    else:
        # Un-comment the line below if you want to see Taken domains that failed DNS but passed WHOIS (e.g. Parked domains)
        # return (domain_name, message) 
        return None

def generate_repeating_domains(tlds, chars, length):
    """Generator for 'aaa', 'bbb', '111' style domains."""
    for char in chars:
        base_name = char * length
        for tld in tlds:
            yield f"{base_name}.{tld}"

def main():
    print(f"--- Starting WHOIS-Verified Scan for Repeating {LENGTH}-char Domains ---")
    print(f"Targets: aaa.{TLDS[0]}, bbb.{TLDS[0]}, etc.")
    print("NOTE: This script runs slowly intentionally to avoid WHOIS bans.\n")
    
    domain_list = list(generate_repeating_domains(TLDS, CHARS, LENGTH))
    
    found_count = 0
    
    with open(OUTPUT_FILE, "w") as f:
        # We use fewer workers because WHOIS is sensitive to concurrency
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_domain = {executor.submit(process_domain, d): d for d in domain_list}
            
            for future in concurrent.futures.as_completed(future_to_domain):
                result = future.result()
                
                if result:
                    domain, status = result
                    found_count += 1
                    
                    # Formatting output
                    output = f"✅ MATCH FOUND: {domain} | {status}"
                    print(output)
                    f.write(output + "\n")
                    f.flush()

    print("-" * 40)
    print(f"Scan Complete. Found {found_count} available domains.")
    print(f"Results saved to {OUTPUT_FILE}")

if __name__ == "__main__":
    main()