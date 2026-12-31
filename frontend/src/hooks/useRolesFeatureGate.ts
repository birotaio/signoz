export const useRolesFeatureGate = (): {
	isRolesEnabled: boolean;
	isLoading: boolean;
} => ({ isRolesEnabled: true, isLoading: false });
