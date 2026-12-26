-- Migration 022: team-scoped profiles, profile on sign-up, org_id on direct collector writes

CREATE OR REPLACE FUNCTION public.shares_org(other_user UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.organization_members m
    WHERE m.user_id = other_user AND m.org_id IN (SELECT public.user_org_ids())
  );
$$ LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public;

DROP POLICY IF EXISTS "Read user profiles" ON public.user_profiles;
DROP POLICY IF EXISTS "Read own or team profiles" ON public.user_profiles;
CREATE POLICY "Read own or team profiles" ON public.user_profiles
  FOR SELECT USING (auth.uid() = id OR auth.uid() = user_id OR public.shares_org(user_id));

DROP POLICY IF EXISTS "Admins manage user profiles" ON public.user_profiles;
CREATE POLICY "Admins manage user profiles" ON public.user_profiles
  FOR ALL USING (public.get_user_role() = 'ADMIN' AND public.shares_org(user_id))
  WITH CHECK (public.get_user_role() = 'ADMIN' AND public.shares_org(user_id));

-- Every new account gets a VIEWER profile, even before email confirmation
CREATE OR REPLACE FUNCTION public.create_profile_for_new_user()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO public.user_profiles (id, user_id, email, name, role)
  VALUES (NEW.id, NEW.id, NEW.email,
          COALESCE(NEW.raw_user_meta_data ->> 'name', split_part(NEW.email, '@', 1)), 'VIEWER')
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

DROP TRIGGER IF EXISTS trg_create_profile ON auth.users;
CREATE TRIGGER trg_create_profile AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.create_profile_for_new_user();

INSERT INTO public.user_profiles (id, user_id, email, name, role)
SELECT u.id, u.id, u.email, split_part(u.email, '@', 1), 'VIEWER'
FROM auth.users u
WHERE u.email IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM public.user_profiles p WHERE p.user_id = u.id OR p.id = u.id)
ON CONFLICT DO NOTHING;

-- Collectors write with owner_id only; add the owner's active team
CREATE OR REPLACE FUNCTION public.stamp_owner_org()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.org_id IS NULL AND NEW.owner_id IS NOT NULL THEN
    SELECT p.org_id INTO NEW.org_id
    FROM public.user_profiles p
    JOIN public.organization_members m ON m.org_id = p.org_id AND m.user_id = NEW.owner_id
    WHERE p.user_id = NEW.owner_id OR p.id = NEW.owner_id
    LIMIT 1;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['alerts', 'incidents', 'network_events'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS trg_stamp_owner_org ON public.%I', t);
    EXECUTE format('CREATE TRIGGER trg_stamp_owner_org BEFORE INSERT ON public.%I
      FOR EACH ROW EXECUTE FUNCTION public.stamp_owner_org()', t);
  END LOOP;
END $$;
