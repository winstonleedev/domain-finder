import dns.resolver
import string
import concurrent.futures
import time
import whois  # pip install python-whois

# --- CONFIGURATION ---
TLDS = ['com', 'net', 'org', 'app', 'dev', 'io', 'ai', 'co', 'cc', 'biz']
CHARS = string.ascii_lowercase + string.digits  # a-z and 0-9
LENGTH = 4
MAX_WORKERS = 10  # Lower workers since we have fewer targets now
OUTPUT_FILE = "repeating_domains.txt"
DNS_SERVER = "8.8.8.8"

def get_resolver():
    """Configures a resolver to use Google DNS."""
    resolver = dns.resolver.Resolver()
    resolver.nameservers = [DNS_SERVER]
    resolver.timeout = 2
    resolver.lifetime = 2
    return resolver

def verify_with_ping(domain):
    """
    Pings the domain to confirm it's unreachable.
    Returns True if the ping FAILS (host not found), which is good for availability.
    Returns False if the ping SUCCEEDS (host exists).
    """
    # Determine flags based on OS (Windows uses -n, Linux/Mac uses -c)
    param = '-n' if platform.system().lower() == 'windows' else '-c'
    
    try:
        # We ping once, with a 1-second timeout
        # stdout=DEVNULL hides the ping output from your console
        command = ['ping', param, '1', domain]
        subprocess.check_call(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        
        # If check_call succeeds, the ping worked -> Domain exists
        return False 
    except subprocess.CalledProcessError:
        # Ping failed (likely "Unknown Host") -> Domain likely empty
        return True

def process_domain(domain_name):
    """
    Full check: DNS followed by Ping.
    Returns: (domain_name, status_message or None)
    """
    resolver = get_resolver()
    
    # --- Step 1: DNS Lookup ---
    try:
        resolver.resolve(domain_name, 'A')
        # If this succeeds, the domain resolves to an IP -> Taken
        return None 
    except dns.resolver.NXDOMAIN:
        # DNS says it doesn't exist. Proceed to Ping check.
        pass 
    except (dns.resolver.NoAnswer, dns.resolver.Timeout, dns.resolver.NoNameservers):
        # Inconclusive errors -> Skip to be safe
        return None
    except Exception:
        return None

    # --- Step 2: Ping Confirmation ---
    # We only ping if DNS returned NXDOMAIN
    if verify_with_ping(domain_name):
        return (domain_name, "AVAILABLE (DNS+Ping Confirmed)")
    else:
        return (domain_name, "TAKEN (DNS missing, but Ping responded)")

def generate_repeating_domains(tlds, chars, length):
    """Generator for 'aaa', 'bbb', '111' style domains."""
    for char in chars:
        base_name = char * length # e.g., 'a' * 3 = 'aaa'
        for tld in tlds:
            yield f"{base_name}.{tld}"

def main():
    print(f"--- Starting Scan for Repeating {LENGTH}-char Domains ---")
    print(f"Patterns: aaa.{TLDS[0]}, bbb.{TLDS[0]}, etc.")
    
    # Create the generator
    # We convert to list here because the set is small (36 chars * TLD count)
    domain_list = list(generate_repeating_domains(TLDS, CHARS, LENGTH))
    print(f"Total domains to check: {len(domain_list)}")
    print("-" * 40)

    found_count = 0

    with open(OUTPUT_FILE, "w") as f:
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            # Map futures
            future_to_domain = {executor.submit(process_domain, d): d for d in domain_list}
            
            for future in concurrent.futures.as_completed(future_to_domain):
                result = future.result()
                
                if result:
                    domain, status = result
                    found_count += 1
                    output = f"[+] {domain} : {status}"
                    print(output)
                    f.write(output + "\n")
                    f.flush()

    print("-" * 40)
    print(f"Scan Complete. Found {found_count} candidates.")
    print(f"Results saved to {OUTPUT_FILE}")

if __name__ == "__main__":
    main()